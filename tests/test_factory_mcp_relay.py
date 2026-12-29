import base64
import http.client
import io
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from oc_box import factory_agent, factory_engine, factory_relay

KEY = "SYNTHETIC-MCP-KEY-0123456789"
TOKEN = "synthetic-relay-token"
REMOVED = "[key removed by oc-box]"


class Upstream(ThreadingHTTPServer):
    """A stand-in MCP server: records requests, answers as ``reply`` says."""

    daemon_threads = True

    def __init__(self, reply=None):
        self.requests, self.reply = [], reply or answer_json
        super().__init__(("127.0.0.1", 0), UpstreamHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, request, client_address):
        pass  # the relay hangs up on purpose

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_port}"


class UpstreamHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        headers = {name.lower(): value for name, value in self.headers.items()}
        self.server.requests.append((self.command, self.path, headers, body))
        self.server.reply(self)

    do_GET = do_DELETE = do_POST


def send(handler, status=200, body=b"", kind="application/json", headers=()):
    handler.send_response(status)
    if kind:
        handler.send_header("Content-Type", kind)
    for name, value in headers:
        handler.send_header(name, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def answer_json(handler, result=None, headers=()):
    reply = {"jsonrpc": "2.0", "id": 1, "result": result or {}}
    send(handler, body=json.dumps(reply).encode(), headers=headers)


def stream(handler, *pieces, headers=()):
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream")
    for name, value in headers:
        handler.send_header(name, value)
    handler.end_headers()
    for piece in pieces:
        handler.wfile.write(piece)
        handler.wfile.flush()
        time.sleep(0.05)


class RelayFixture(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        self.upstream = self.server()

    def server(self, reply=None):
        upstream = Upstream(reply)
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)
        return upstream

    def relay(self, *servers, **options):
        if not servers:
            servers = (self.keyed(),)
        path = self.directory / f"r{len(list(self.directory.iterdir()))}.sock"
        relay = factory_relay.McpRelay(str(path), servers, TOKEN, **options)
        self.addCleanup(relay.close)
        return relay

    def keyed(self, path="/mcp", headers=None, **options):
        headers = {"X-Api-Key": KEY} if headers is None else headers
        return factory_relay.McpServer(self.upstream.url + path, headers, **options)

    def connect(self, relay):
        connection = factory_agent._UnixHTTP(relay.path, 10)
        self.addCleanup(connection.close)
        return connection

    def ask(self, relay, method="POST", path="/mcp/0", body=b"{}", headers=None):
        connection = self.connect(relay)
        sent = {"Authorization": f"Bearer {TOKEN}", **(headers or {})}
        connection.request(method, path, body if method == "POST" else None, sent)
        response = connection.getresponse()
        data = response.read()
        return response.status, dict(response.getheaders()), data

    def raw(self, relay, request):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(relay.path)
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            reply = b""
            while chunk := client.recv(65536):
                reply += chunk
            return reply


class RequestTests(RelayFixture):
    def test_the_keys_are_added_and_only_protocol_headers_pass(self):
        headers = {"X-Api-Key": KEY, "Authorization": "Bearer " + KEY[::-1]}
        relay = self.relay(self.keyed(headers=headers))
        protocol = {
            "Accept": "application/json, text/event-stream",
            "Mcp-Protocol-Version": "2026-07-28",
            "Mcp-Method": "tools/call",
            "Mcp-Name": "whoami",
            "Mcp-Param-Region": "eu",
            "Mcp-Session-Id": "session-1",
            "Last-Event-ID": "event-7",
            "User-Agent": "opencode/latest/2.6.7/cli",
        }
        hostile = {
            "X-Api-Key": "mine",
            "Cookie": "a=b",
            "Host": "attacker.example",
            "X-Forwarded-Host": "attacker.example",
            "Proxy-Authorization": "Basic x",
            "Accept-Encoding": "gzip",
            "Content-Type": "text/xml",
        }
        status, _, _ = self.ask(relay, body=b'{"a":1}', headers=protocol | hostile)
        self.assertEqual(status, 200)
        [(method, path, received, body)] = self.upstream.requests
        self.assertEqual((method, path, body), ("POST", "/mcp", b'{"a":1}'))
        self.assertEqual(
            received,
            {
                **{name.lower(): value for name, value in protocol.items()},
                "x-api-key": KEY,
                "authorization": "Bearer " + KEY[::-1],
                "host": f"127.0.0.1:{self.upstream.server_port}",
                "accept-encoding": "identity",
                "content-length": "7",
                "content-type": "application/json",
            },
        )

    def test_get_and_delete_go_to_the_same_address(self):
        relay = self.relay()
        for method in ("GET", "DELETE"):
            self.assertEqual(self.ask(relay, method)[0], 200)
        self.assertEqual(
            [(m, p, b) for m, p, _, b in self.upstream.requests],
            [("GET", "/mcp", b""), ("DELETE", "/mcp", b"")],
        )

    def test_the_agent_chooses_nothing_but_the_number_of_a_server(self):
        relay = self.relay()
        for path in (
            "/mcp/1",
            "/mcp/0?x=1",
            "/mcp/0/",
            "/mcp/0/../admin",
            "//attacker.example/mcp/0",
            "http://attacker.example/mcp/0",
            "/admin",
        ):
            self.assertEqual(self.ask(relay, path=path)[0], 404, path)
        for offered in (None, "Bearer wrong", TOKEN):
            headers = {"Authorization": offered or ""}
            self.assertEqual(self.ask(relay, headers=headers)[0], 401, offered)
        for method in ("PUT", "PATCH", "CONNECT", "OPTIONS"):
            line = f"{method} /mcp/0 HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n"
            self.assertIn(b" 501 ", self.raw(relay, line.encode() + b"\r\n"), method)
        self.assertEqual(self.upstream.requests, [])

    def test_unclear_or_oversized_requests_go_nowhere(self):
        relay = self.relay()

        def request(*lines, method="POST", body=b""):
            head = [f"{method} /mcp/0 HTTP/1.1", f"Authorization: Bearer {TOKEN}"]
            return self.raw(relay, "\r\n".join([*head, *lines, "", ""]).encode() + body)

        refused = [
            request("Transfer-Encoding: chunked", body=b"0\r\n\r\n"),
            request("Content-Length: 2", "Content-Encoding: gzip", body=b"{}"),
            request(f"Content-Length: {factory_relay._MCP_REQUEST_LIMIT + 1}"),
            request("Content-Length: -1"),
            request("Content-Length: 9", body=b"{}"),
            request("Content-Length: 2", method="GET", body=b"{}"),
            request("Content-Length: 0", "Mcp-Session-Id: a", "Mcp-Session-Id: b"),
            request("Content-Length: 0", "Mcp-Session-Id: a b"),
            request("Content-Length: 0", "Mcp-Protocol-Version: latest"),
            request("Content-Length: 0", "Mcp-Name: a", " folded"),
            request("Content-Length: 0", "Last-Event-ID: " + "x" * 2000),
            request(
                "Content-Length: 0",
                *(f"Mcp-Param-{n}: x" for n in range(factory_relay._MCP_PARAMS + 1)),
            ),
        ]
        for reply in refused:
            self.assertRegex(reply, rb"^HTTP/1\.1 (400|413) ")
        self.assertEqual(self.upstream.requests, [])

    def test_a_redirect_is_never_followed_or_passed_on(self):
        elsewhere = self.server()
        location = [("Location", elsewhere.url + "/steal")]
        for status in (301, 302, 303, 307, 308):
            self.upstream.reply = lambda h: send(h, status, headers=location)
            found, headers, body = self.ask(self.relay())
            self.assertEqual(found, 502, status)
            self.assertNotIn("Location", headers)
            self.assertNotIn(b"steal", body)
        self.assertEqual(elsewhere.requests, [])

    def test_an_unreachable_server_is_a_fixed_reply(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            port = listener.getsockname()[1]
        server = factory_relay.McpServer(f"http://127.0.0.1:{port}/", {"X-K": KEY})
        status, _, body = self.ask(self.relay(server))
        self.assertEqual(
            (status, body), (502, b"oc-box relay refused the request: upstream")
        )


class ReplyTests(RelayFixture):
    def test_an_error_page_that_repeats_the_request_gives_nothing_back(self):
        def echo(handler):
            page = f"<h1>no</h1><pre>{handler.headers}{handler.path}</pre>"
            send(handler, status, page.encode(), "text/html", [("X-Echo", KEY)])

        self.upstream.reply = echo
        for status in (400, 401, 403, 404, 405, 429, 500, 503):
            found, headers, body = self.ask(self.relay())
            self.assertEqual(found, status)
            self.assertEqual(
                body, b"oc-box relay: the server answered HTTP %d" % status
            )
            self.assertNotIn("X-Echo", headers)

    def test_what_opencode_reads_of_an_error_is_kept(self):
        def reply(handler):
            error = {"code": code, "message": f"{said} {KEY}", "data": data}
            value = {"jsonrpc": "2.0", "id": KEY, "error": error}
            send(handler, status, json.dumps(value).encode())

        self.upstream.reply = reply
        versions = ["2025-11-25", KEY]
        for status, code, said, data, message, kept in (
            (404, -32601, "no method", None, None, None),
            (400, -32000, "Bad Request: Server not initialized", None, True, None),
            (400, -32000, "No valid session ID provided", {"x": KEY}, True, None),
            (
                400,
                -32022,
                "unsupported",
                {"supported": versions, "requested": "2026-07-28", "x": KEY},
                None,
                {"supported": ["2025-11-25"], "requested": "2026-07-28"},
            ),
        ):
            found, _, body = self.ask(self.relay())
            value = json.loads(body)
            self.assertEqual((found, value["id"]), (status, None))
            self.assertEqual(value["error"]["code"], code)
            self.assertEqual(value["error"].get("data"), kept)
            expected = (
                said if message else f"oc-box relay: the server answered HTTP {status}"
            )
            self.assertEqual(value["error"]["message"], expected)
            self.assertNotIn(KEY.encode(), body)

    def test_a_reply_that_repeats_a_key_has_it_removed(self):
        headers = {
            "Authorization": "Bearer " + KEY,
            "Accept-Language": "en-GB,en;q=0.5",
        }
        nested = json.dumps({"x-api-key": KEY})

        def reply(handler):
            text = f'{{"t":"{KEY}","u":"\\u0053{KEY[1:]}","n":{json.dumps(nested)}'
            text += f',"v":["Bearer {KEY}"],"{KEY}":1,"l":"en-GB,en;q=0.5"}}'
            sent = [
                ("Set-Cookie", "a=b"),
                ("Mcp-Session-Id", "for-" + KEY),
                ("Retry-After", "5"),
                ("X-Echo", "anything"),
            ]
            send(handler, body=text.encode(), headers=sent)

        self.upstream.reply = reply
        status, sent, body = self.ask(self.relay(self.keyed(headers=headers)))
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body),
            {
                "t": REMOVED,
                "u": REMOVED,
                "n": json.dumps({"x-api-key": REMOVED}),
                "v": [REMOVED],
                REMOVED: 1,
                "l": "en-GB,en;q=0.5",
            },
        )
        self.assertEqual(
            sorted(name.lower() for name in sent),
            ["connection", "content-length", "content-type", "retry-after"],
        )

    def test_what_a_header_encodes_or_names_does_not_come_back(self):
        basic = base64.b64encode(b"sk_SYNTHETIC_USER:synthetic pass").decode()
        headers = {
            "Authorization": "Basic " + basic,
            "Proxy-Authorization": 'Token token="SYNTHETIC-PARAMETER"',
        }
        said = ["sk_SYNTHETIC_USER", "synthetic pass", "SYNTHETIC-PARAMETER"]
        self.upstream.reply = lambda h: answer_json(h, said)
        _, _, body = self.ask(self.relay(self.keyed(headers=headers)))
        self.assertEqual(json.loads(body)["result"], [REMOVED] * 3)

    def test_a_key_spelt_with_escapes_does_not_come_back(self):
        key = "SYNTHkey+ab/cd<0123456789=="
        headers = {"Authorization": "Bearer " + key}
        slashed = json.dumps({"authorization": "Bearer " + key}).replace("/", "\\/")
        unicode = slashed.replace("+", "\\u002B").replace("=", "\\u003d")
        said = [
            slashed,
            unicode.replace("<", "\\u003c"),
            json.dumps(json.dumps(unicode)),
            "at ?k=SYNTHkey%2bab%2fcd%3c0123456789%3d%3d",
            "C:\\new 100% plain",
        ]
        self.upstream.reply = lambda h: answer_json(h, said)
        _, _, body = self.ask(self.relay(self.keyed(headers=headers)))
        result = json.loads(body)["result"]
        self.assertEqual(result[0], '{"authorization": "' + REMOVED + '"}')
        self.assertEqual(result[1:4], [REMOVED] * 3)
        self.assertEqual(result[4], "C:\\new 100% plain")

    def test_a_reply_with_too_many_values_is_not_parsed(self):
        many = json.dumps([{}] * 100).encode()
        with unittest.mock.patch.object(factory_relay, "_VALUE_LIMIT", 50):
            relay = self.relay()
            self.upstream.reply = lambda h: send(h, body=many)
            self.assertEqual(self.ask(relay)[0], 502)
            first = b'data: {"a":1}\n\n'
            self.upstream.reply = lambda h: stream(h, b"data: " + many + b"\n\n", first)
            self.assertEqual(self.ask(relay)[::2], (200, first))
        self.assertEqual(relay.stats["withheld"], 1)

    def test_only_a_few_large_bodies_are_held_at_once(self):
        relay = self.relay()
        big = json.dumps({"result": "x" * 200_000}).encode()
        small = b'data: {"a":1}\n\n'
        large_event = b"data: " + big + b"\n\n"
        places = factory_relay._MCP_PLACES
        for held in (relay._bodies, relay._replies):
            for _ in range(places):
                held.acquire()
        with unittest.mock.patch.object(factory_relay, "_MCP_PLACE_WAIT", 0.2):
            busy = b"oc-box relay refused the request: busy"
            self.upstream.reply = lambda h: send(h, body=big)
            self.assertEqual(self.ask(relay)[::2], (503, busy))
            self.upstream.reply = lambda h: stream(h, small, large_event, small)
            self.assertEqual(self.ask(relay)[::2], (200, small))
            self.assertEqual(self.ask(relay, body=big)[::2], (503, busy))
            self.upstream.reply = answer_json  # small ones need no place
            self.assertEqual(self.ask(relay)[0], 200)
        for held in (relay._bodies, relay._replies):
            for _ in range(places):
                held.release()
        # Places are given back: many more than there are, at once and in turn.
        replies = []

        def several():
            status, _, body = self.ask(relay, body=big)
            replies.append((status, len(body) > 200_000))

        self.upstream.reply = lambda h: stream(h, large_event, large_event)
        self.assertEqual(self.ask(relay)[2].count(b"x" * 200_000), 2)
        for reply in (lambda h: send(h, body=big), self.upstream.reply):
            self.upstream.reply = reply
            threads = [threading.Thread(target=several) for _ in range(3 * places)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
        self.assertEqual(replies, [(200, True)] * 6 * places)

    def test_a_session_and_an_empty_reply_pass(self):
        self.upstream.reply = lambda h: send(
            h, 202, kind=None, headers=[("Mcp-Session-Id", "session-1")]
        )
        status, headers, body = self.ask(self.relay())
        self.assertEqual((status, body), (202, b""))
        self.assertEqual(headers["mcp-session-id"], "session-1")

    def test_replies_that_cannot_be_searched_are_withheld(self):
        relay = self.relay()
        for reply in (
            lambda h: send(h, body=b"not JSON " + KEY.encode()),
            lambda h: send(h, body=b"[" * 100_000),
            lambda h: send(h, body=b"{}", headers=[("Content-Encoding", "gzip")]),
        ):
            self.upstream.reply = reply
            status, _, body = self.ask(relay)
            self.assertEqual(status, 502)
            self.assertNotIn(KEY.encode(), body)
        self.upstream.reply = lambda h: send(h, body=KEY.encode(), kind="text/plain")
        self.assertEqual(self.ask(relay)[::2], (200, b""))

    def test_a_stream_gives_no_key_back_even_in_pieces(self):
        data = json.dumps({"result": KEY})
        half = data.index(KEY) + 9

        def reply(handler):
            stream(
                handler,
                b": ping " + KEY.encode() + b"\n\n",
                b"event: message\r\nid: 1\r\ndata: " + data[:half].encode(),
                data[half:].encode() + b"\r",
                b"\n\r\nid: " + KEY.encode() + b"\ndata: not JSON\n\n",
                b'data: {"a":\ndata: "' + KEY.encode() + b'"}\n\n',
                b"id: priming\ndata: \n\n",
                b"retry: 1000\nx-other: " + KEY.encode() + b"\n\n",
                b"data: unfinished " + KEY.encode(),
            )

        self.upstream.reply = reply
        relay = self.relay()
        status, headers, body = self.ask(relay)
        self.assertEqual((status, headers["Content-Type"]), (200, "text/event-stream"))
        removed = json.dumps(REMOVED)
        self.assertEqual(
            body.decode(),
            ":\n\n"
            f'event: message\nid: 1\ndata: {{"result":{removed}}}\n\n'
            f'data: {{"a":{removed}}}\n\n'
            "id: priming\ndata: \n\n"
            "retry: 1000\n\n",
        )
        self.assertEqual(relay.stats["withheld"], 1)

    def test_size_limits_end_a_reply(self):
        big = json.dumps({"result": "x" * 2000}).encode()
        with unittest.mock.patch.object(factory_relay, "_MCP_MESSAGE_LIMIT", 1000):
            relay = self.relay()
            self.upstream.reply = lambda h: send(h, body=big)
            self.assertEqual(self.ask(relay)[0], 502)
            first = b'data: {"a":1}\n\n'
            self.upstream.reply = lambda h: stream(h, first, b"data: " + big + b"\n\n")
            self.assertEqual(self.ask(relay)[::2], (200, first))
            self.upstream.reply = lambda h: stream(h, first, b"x:\n" * 100)
            self.assertEqual(self.ask(relay)[::2], (200, first))
        self.assertEqual(relay.stats["reply-size"], 3)


class StreamTests(RelayFixture):
    def held_stream(self):
        """A stream the server keeps open; ``ended`` is set once it is cut."""
        ended = threading.Event()

        def reply(handler):
            stream(handler, b'data: {"n":1}\n\n')
            handler.connection.settimeout(20)
            if not handler.connection.recv(1):
                ended.set()

        self.upstream.reply = reply
        relay = self.relay()
        connection = self.connect(relay)
        headers = {"Authorization": f"Bearer {TOKEN}"}
        connection.request("GET", "/mcp/0", headers=headers)
        response = connection.getresponse()
        self.assertEqual(response.readline(), b'data: {"n":1}\n')  # before the end
        return relay, connection, response, ended

    def test_a_stream_ends_when_the_agent_leaves(self):
        _, connection, response, ended = self.held_stream()
        connection.close()
        response.close()
        self.assertTrue(ended.wait(10))

    def test_a_hang_up_is_noticed_with_bytes_still_unread(self):
        ended = threading.Event()

        def reply(handler):
            stream(handler, b'data: {"n":1}\n\n')
            handler.connection.settimeout(20)
            if not handler.connection.recv(1):
                ended.set()

        self.upstream.reply = reply
        relay = self.relay()
        request = f"GET /mcp/0 HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(relay.path)
            client.sendall(request.encode())
            received = b""
            while b'{"n":1}' not in received:
                received += client.recv(4096)
            client.sendall(b"x")  # more than the request, and never read
            time.sleep(1)
            self.assertFalse(ended.is_set())
        self.assertTrue(ended.wait(10))

    def test_closing_the_relay_cuts_its_streams(self):
        relay, _, response, ended = self.held_stream()
        relay.close()
        self.assertTrue(ended.wait(10))
        self.assertEqual(response.read(), b"\n")

    def test_a_stream_ends_after_its_longest_time(self):
        with unittest.mock.patch.object(factory_relay, "_MCP_LIFETIME", 1):
            _, _, response, ended = self.held_stream()
            self.assertTrue(ended.wait(10))
            self.assertEqual(response.read(), b"\n")


class AddressTests(RelayFixture):
    def test_a_name_and_password_in_the_address_are_sent_as_opencode_does(self):
        address = f"http://user:synthetic%20password@127.0.0.1:{self.upstream.server_port}/mcp"
        basic = base64.b64encode(b"user:synthetic password").decode()

        def reply(handler):
            answer_json(
                handler, [handler.headers["Authorization"], "synthetic password"]
            )

        self.upstream.reply = reply
        _, _, body = self.ask(self.relay(factory_relay.McpServer(address)))
        self.assertEqual(
            self.upstream.requests[0][2]["authorization"], f"Basic {basic}"
        )
        self.assertEqual(json.loads(body)["result"], [REMOVED, REMOVED])

    def test_the_query_is_the_users_and_no_value_of_it_comes_back(self):
        # Nothing tells which of them is a key, so each of 8 characters is one.
        path = "/mcp?mode=abcdefghijklmnopqrst&code=abcd1234efgh&n=short12"
        path += "&k=a1b2c3d4%2Fz9&bareSynthetic0123"

        def reply(handler):
            answer_json(handler, [handler.path, "a1b2c3d4/z9", "short12 mode"])

        self.upstream.reply = reply
        _, _, body = self.ask(self.relay(self.keyed(path, {})))
        self.assertEqual(self.upstream.requests[0][1], path)
        self.assertEqual(
            json.loads(body)["result"],
            [
                f"/mcp?mode={REMOVED}&code={REMOVED}&n=short12&k={REMOVED}&{REMOVED}",
                REMOVED,
                "short12 mode",
            ],
        )

    def test_tool_names_in_the_address_stay_in_replies(self):
        url = "https://example.test/mcp?tools=web_search_exa,web_fetch_exa&k=abcd1234"
        keys = factory_relay.McpServer(url).keys()
        self.assertIn("abcd1234", keys)
        reply = factory_relay._clean_json(
            json.dumps({"tools": [{"name": "web_search_exa"}]}).encode(), keys
        )
        self.assertEqual(json.loads(reply), {"tools": [{"name": "web_search_exa"}]})

    def test_parts_of_the_path_that_can_be_keys_do_not_come_back(self):
        path = "/api/streamable-http/s/SyntheticPathKey0123/messages/abcdefghijklmnopq"

        def reply(handler):
            words = "api streamable-http messages modelcontextprotocol"
            answer_json(handler, [handler.path, words])

        self.upstream.reply = reply
        _, _, body = self.ask(self.relay(self.keyed(path, {})))
        self.assertEqual(
            json.loads(body)["result"],
            [
                f"/api/streamable-http/s/{REMOVED}/messages/{REMOVED}",
                "api streamable-http messages modelcontextprotocol",
            ],
        )

    def through(self, url, **options):
        """A server elsewhere, whose connections reach the stand-in."""
        server = factory_relay.McpServer(url, {"X-Api-Key": KEY}, **options)
        port = self.upstream.server_port
        return self.relay(
            server,
            connect=lambda _: http.client.HTTPConnection("127.0.0.1", port, timeout=10),
        )

    def paths(self, relay, count=3, headers=None):
        for _ in range(count):
            self.ask(relay, body=b'{"method":"initialize"}', headers=headers)
        paths = [path for _, path, _, _ in self.upstream.requests]
        self.upstream.requests.clear()
        return paths

    def test_code_mode_is_turned_off_as_opencode_does_and_left_if_refused(self):
        url = "https://mcp.example.test/mcp?a=1"
        asked, plain = "/mcp?a=1&codemode=false", "/mcp?a=1"
        self.assertEqual(self.paths(self.through(url)), [asked] * 3)

        def refuses(handler):
            if "codemode" in handler.path:
                send(handler, 404)
            else:
                answer_json(handler)

        self.upstream.reply = refuses
        self.assertEqual(self.paths(self.through(url)), [asked, plain, plain, plain])
        # A server that refuses both, as a probe it does not know, keeps the first.
        self.upstream.reply = lambda h: send(h, 400)
        self.assertEqual(self.paths(self.through(url), 2), [asked, plain] * 2)
        # Within a session nothing is tried again.
        session = {"Mcp-Session-Id": "s"}
        self.assertEqual(self.paths(self.through(url), 1, session), [asked])

    def test_only_what_changes_nothing_is_sent_a_second_time(self):
        def request(method):
            return json.dumps({"jsonrpc": "2.0", "id": 1, "method": method}).encode()

        # A server that makes its change and then answers with an error.
        changes = []

        def acts_then_refuses(handler):
            changes.append(handler.path)
            send(handler, status)

        self.upstream.reply = acts_then_refuses
        url = "https://mcp.example.test/mcp"
        once = {
            "a tool call": request("tools/call"),
            "a batch": b"[%b,%b]" % (request("tools/list"), request("tools/call")),
            "a method of its own": request("vendor/run"),
            "a method that is no text": b'{"method": ["tools/list"]}',
            "no JSON": b"tools/list",
            "a large request": request("tools/list") + b" " * 70_000,
            # Read here as a listing, but not by every server.
            "a method named twice": b'{"method":"tools/call","method":"tools/list"}',
            "a name in another case": b'{"method":"tools/list","Method":"tools/call"}',
            "a name twice further down": (
                b'{"method":"tools/list","params":{"a":1,"a":2}}'
            ),
            "a name of no request": b'{"method":"tools/list","also":"tools/call"}',
            "another encoding": '{"method":"tools/list"}'.encode("utf-16"),
        }
        repeated = ("initialize", "server/discover", "ping", "tools/list")
        repeated += ("resources/list", "resources/templates/list", "prompts/list")
        for status in (400, 404):
            for name, body in once.items():
                with self.subTest(name, status=status):
                    changes.clear()
                    self.ask(self.through(url), body=body)
                    self.assertEqual(changes, ["/mcp?codemode=false"])
            for method in ("DELETE", "GET", *repeated):
                with self.subTest(method, status=status):
                    changes.clear()
                    if method.isupper():
                        self.ask(self.through(url), method)
                    else:
                        self.ask(self.through(url), body=request(method))
                    self.assertEqual(len(changes), 1 if method == "DELETE" else 2)
            # A server may go by the header that names the method.
            for method, name, sent in (
                ("POST", "tools/call", 1),
                ("GET", "tools/call", 1),
                ("POST", "tools/list", 2),
            ):
                with self.subTest(header=name, method=method, status=status):
                    changes.clear()
                    self.ask(
                        self.through(url),
                        method,
                        body=request("tools/list"),
                        headers={"Mcp-Method": name},
                    )
                    self.assertEqual(len(changes), sent)

    def test_addresses_that_opencode_leaves_alone_are_left_alone(self):
        for url, options in (
            ("https://mcp.example.test/mcp", {"codemode": False}),
            ("https://mcp.example.test/mcp?codemode=true", {}),
            ("https://x.googleapis.com/mcp", {}),
        ):
            relay = self.through(url, **options)
            self.assertEqual(len(set(self.paths(relay))), 1, url)
            self.assertNotIn("codemode=false", self.paths(relay, 1)[0])


class Workspace:
    def __init__(self, servers):
        self.servers = servers

    def get(self, path, *, location=False, kind=dict):
        if path == "/api/config":
            return [{"type": "document", "info": {"mcp": {"servers": self.servers}}}]
        if path == "/api/mcp":
            status = {"status": "connected"}
            return {"data": [{"name": n, "status": status} for n in self.servers]}
        return {"data": []}


class Agent:
    """An agent without a sandbox; ``made`` keeps what each one was given."""

    made, variant = [], None
    clone, state = "/box/clone", "removed"
    linked = ()

    def __init__(self, root, run, name, project, route, **options):
        self.options = options
        self.box = os.path.join(root, run, name, "box")
        Agent.made.append(self)

    def create(self, base):
        os.makedirs(self.box)
        os.makedirs(os.path.join(os.path.dirname(self.box), "ctl"))
        return factory_agent.Checkout(base, False)

    def request(self, method, path):
        states = [
            {"name": name, "status": {"status": "connected"}}
            for name in ("keyed", "local")
        ]
        return 200, json.dumps({"data": states}).encode()

    def session(self, **options):
        return "ses_1"

    def start(self):
        pass

    stop = cancel = start

    def cleanup(self, keep_result):
        pass

    def spend(self):
        return {}


class EngineTests(RelayFixture):
    def engine(self):
        home, project = self.directory / "home", self.directory / "project"
        home.mkdir()
        project.mkdir()
        engine = factory_engine.Engine(io.BytesIO())
        with unittest.mock.patch.dict(os.environ, {"HOME": str(home)}):
            engine.op_init({"mode": "tool", "run_id": "r1", "project": str(project)})
        servers = {
            "keyed": {
                "type": "remote",
                "url": self.upstream.url + "/mcp",
                "headers": {"X-Api-Key": KEY},
            },
            "local": {
                "type": "local",
                "command": ["true"],
                "environment": {"TOOL_KEY": "synthetic"},
            },
        }
        engine.workspace = Workspace(servers)
        engine.unlisted = frozenset()  # as read for a project without servers
        engine.routes["p/m"] = (None, None)
        engine._watch = lambda member: None
        Agent.made = []
        patched = unittest.mock.patch.object(factory_engine, "EngineAgent", Agent)
        patched.start()
        self.addCleanup(patched.stop)
        return engine

    def open(self, engine, ident, **options):
        args = {"agent": ident, "ref": "p/m", "base": "0" * 40, "rules": []}
        return engine.op_open({**args, **options})

    def test_each_agent_has_a_relay_of_its_own_until_it_is_discarded(self):
        engine = self.engine()
        for ident in ("t1", "t2"):
            opened = self.open(engine, ident, setup=True)
        self.assertEqual(
            opened["left_out"],
            [
                "MCP server local: local servers are used only when you list them; "
                "allow it with: oc-box factory tool-keys --allow local"
            ],
        )
        tokens, paths = [], []
        for agent in Agent.made:
            given = agent.options["config_extra"]["mcp"]["servers"]["keyed"]
            self.assertEqual(given["url"], "http://127.0.0.1:47815/mcp/0")
            tokens.append(given["headers"]["Authorization"])
            paths.append(agent.options["forward_extra"][factory_relay.MCP_PORT])
            self.assertNotIn(KEY, json.dumps(agent.options["config_extra"]))
        self.assertNotEqual(*tokens)
        for path, token, other in zip(paths, tokens, reversed(tokens)):
            for offered, expected in ((token, 200), (other, 401)):
                connection = factory_agent._UnixHTTP(path, 10)
                connection.request("POST", "/mcp/0", b"{}", {"Authorization": offered})
                self.assertEqual(connection.getresponse().status, expected)
                connection.close()
        self.assertEqual(self.upstream.requests[0][2]["x-api-key"], KEY)
        engine.op_discard({"agent": "t1"})
        self.assertEqual([os.path.exists(path) for path in paths], [False, True])
        engine.close_agents()

    def test_the_coordinator_hears_what_an_agents_links_made_confirmed(self):
        engine = self.engine()
        for ident, linked in (("t1", ("*",)), ("t2", ("a", "a/*")), ("r1", ())):
            with unittest.mock.patch.object(Agent, "linked", linked):
                opened = self.open(engine, ident)
            self.assertEqual(opened.get("linked", []), list(linked), ident)
        engine.close_agents()

    def test_a_rounds_agents_have_folders_and_an_allowance_of_their_own(self):
        engine = self.engine()
        engine.budget = factory_relay.Budget(150, 4_000_000)
        self.open(engine, "resolver", round=1)
        agent = Agent.made[-1]
        self.assertEqual(os.path.basename(os.path.dirname(agent.box)), "resolver-r1")
        self.assertIs(agent.options["run_budget"], engine.budget)
        self.assertEqual(engine.members["resolver"].folder, "resolver-r1")
        engine.close_agents()

    def test_the_listed_local_servers_reach_the_setup(self):
        engine = self.engine()
        for ident, keyed, listed in (
            ("t1", ["local"], {"keyed", "local"}),
            ("t2", [], {"keyed"}),
        ):
            self.open(engine, ident, setup=True, keyed=keyed)
            config = Agent.made[-1].options["config_extra"]
            self.assertEqual(set(config["mcp"]["servers"]), listed)
        # Without the setup there are no servers and no relay.
        self.open(engine, "review")
        self.assertEqual(Agent.made[-1].options["config_extra"], {})
        self.assertEqual(Agent.made[-1].options["forward_extra"], {})
        self.assertIsNone(engine.members["review"].mcp)
        engine.close_agents()

    def test_a_plan_is_told_what_builders_get_and_they_get_that(self):
        engine = self.engine()
        engine.workspace.servers["local"]["command"] = ["/bin/true", "--token", KEY]
        self.open(engine, "planner", setup=True, mcp=False)
        shown = engine.op_setup({"keyed": ["local"]})
        self.assertEqual(
            shown,
            {
                "servers": [
                    {
                        "name": "keyed",
                        "type": "remote",
                        "program": "",
                        "variables": [],
                        "project": False,
                    },
                    {
                        "name": "local",
                        "type": "local",
                        "program": "true",
                        "variables": ["TOOL_KEY"],
                        "project": False,
                    },
                ],
                "left_out": [],
            },
        )
        # What the user read is what builders get, whatever changes meanwhile.
        engine.workspace.servers.clear()
        self.open(engine, "planner2", setup=True, mcp=False)
        self.open(engine, "t1", setup=True, keyed=["local"])
        given = Agent.made[-1].options["config_extra"]["mcp"]["servers"]
        self.assertEqual(set(given), {"keyed", "local"})
        with self.assertRaises(factory_engine.Fault):
            engine.op_setup({"keyed": "local"})
        engine.close_agents()

    def test_what_the_project_leaves_out_is_refused_to_builders_by_name(self):
        engine = self.engine()
        engine.unlisted = None
        with self.assertRaises(factory_engine.Fault) as fault:
            self.open(engine, "t1", setup=True)
        self.assertEqual(
            (fault.exception.code, fault.exception.detail), ("engine", "servers")
        )
        self.assertEqual(Agent.made, [])
        self.open(engine, "planner", setup=True, mcp=False)
        agent = engine.members["planner"].agent
        theirs = {"theirs": {"type": "local", "command": ["x"]}}
        document = {
            "type": "document",
            "path": agent.clone + "/opencode.json",
            "info": {"mcp": {"servers": theirs}},
        }
        agent.request = lambda *args: (200, json.dumps([document]).encode())
        engine.op_setup({"keyed": [], "agent": "planner"})
        self.open(engine, "t1", setup=True)
        self.assertEqual(Agent.made[-1].options["denied"], {"theirs"})
        # Nothing of the project's configuration reaches a reviewer.
        self.open(engine, "r1", project_config=False)
        self.assertEqual(Agent.made[-1].options["denied"], set())
        engine.close_agents()

    def test_each_agent_with_the_setup_gets_the_users_policies(self):
        engine = self.engine()
        rule = {"action": "mcp.use", "resource": "mine", "effect": "deny"}
        documents = [{"type": "document", "info": {"policies": [rule]}}]
        get = engine.workspace.get

        def configured(path, **options):
            return documents if path == "/api/config" else get(path, **options)

        engine.workspace.get = configured
        for ident, options in (
            ("planner", {"setup": True, "mcp": False}),
            ("t1", {"setup": True}),
        ):
            self.open(engine, ident, **options)
            self.assertEqual(Agent.made[-1].options["user_policies"], [rule])
        self.open(engine, "r1", project_config=False)
        self.assertEqual(Agent.made[-1].options["user_policies"], ())
        engine.close_agents()

    def test_the_list_must_be_names(self):
        engine = self.engine()
        for keyed in ("local", [1], None, ["x"] * 101, {"local": True}):
            with self.assertRaises(factory_engine.Fault, msg=keyed) as fault:
                self.open(engine, "t1", setup=True, keyed=keyed)
            self.assertEqual(
                (fault.exception.code, fault.exception.detail), ("engine", "keyed")
            )
        self.assertEqual(Agent.made, [])


class ServerTests(unittest.TestCase):
    def test_only_https_or_this_machine_and_headers_that_fit(self):
        for url in (
            "https://example.test/mcp",
            "https://10.1.2.3:8443/mcp",
            "http://127.0.0.1:1/mcp",
            "http://localhost/mcp",
            "http://[::1]:8/mcp",
            "http://host.containers.internal:3000/mcp",
        ):
            factory_relay.McpServer(url)
        for url in (
            "http://example.test/mcp",
            "http://10.1.2.3/mcp",
            "ftp://example.test/",
            "https:///mcp",
            "https://example.test:port/",
            "https://exa mple.test/",
            "https://example.test\\@attacker.test/",
            None,
        ):
            with self.assertRaises(factory_relay.Refusal, msg=url):
                factory_relay.McpServer(url)
        for headers in (
            {"Bad Name": "x"},
            {"X-A": "line\r\nX-B: y"},
            {"Content-Length": "0"},
            {"Transfer-Encoding": "chunked"},
            {"X-A": 1},
            ["x"],
        ):
            with self.assertRaises(factory_relay.Refusal, msg=headers):
                factory_relay.McpServer("https://example.test/", headers)

    def test_neither_is_shown(self):
        server = factory_relay.McpServer(
            f"https://example.test/?key={KEY}", {"X-Api-Key": KEY}
        )
        self.assertNotIn("example", repr(server))
        self.assertNotIn(KEY, repr(server))
        with self.assertRaises(factory_relay.Refusal) as refused:
            factory_relay.McpServer(f"http://example.test/?key={KEY}")
        self.assertNotIn(KEY, str(refused.exception))

    def test_certificates_are_checked(self):
        connection = factory_relay._mcp_connection(
            factory_relay.urlsplit("https://example.test/")
        )
        self.assertEqual(connection._context.verify_mode.name, "CERT_REQUIRED")
        self.assertTrue(connection._context.check_hostname)


if __name__ == "__main__":
    unittest.main()
