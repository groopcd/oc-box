import contextlib
import http.client
import json
import os
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from oc_box import factory_relay as relay


KEY = "SYNTHETIC-PROVIDER-KEY"
TOKEN = "synthetic-agent-token"
# A made-up value in the shape of a GitHub sign-in token.
SIGNIN = "gho_" + "SYNTHETIC0NOT0A0REAL0TOKEN".ljust(36, "0")
COPILOT_HOST = "https://api.business.githubcopilot.com"


def route(api="openai-chat", base="http://127.0.0.1:9/v1", **changes):
    values = {"provider": "fixture", "model": "fixture-model", "key": KEY}
    values.update(changes)
    return relay.ModelRoute(api=api, base_url=base, **values)


def chat(**extra):
    return {
        "model": "fixture-model",
        "messages": [{"role": "user", "content": "hello"}],
        "stream": True,
        "stream_options": {"include_usage": True},
        **extra,
    }


def parts(*content):
    return chat(messages=[{"role": "user", "content": list(content)}])


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class RouteTests(unittest.TestCase):
    def test_oauth_and_other_sign_ins_are_refused_with_fixed_reasons(self):
        def build(provider, credential):
            return relay.ModelRoute.from_credential(
                provider,
                "fixture-model",
                "openai-chat",
                "https://api.example.invalid/v1",
                credential,
            )

        self.assertEqual(build("openai", {"type": "api", "key": KEY}).key, KEY)
        for provider, credential, code in (
            ("openai", {"type": "oauth", "access": "a", "refresh": "r"}, "oauth"),
            ("github-copilot", {"type": "api", "key": KEY}, "oauth"),
            ("github-copilot-enterprise", {"type": "api", "key": KEY}, "oauth"),
            ("openai", {"type": "wellknown", "key": KEY}, "credential"),
            ("openai", {"type": "api"}, "credential"),
            ("openai", {"type": "api", "key": "two words"}, "credential"),
            ("openai", None, "credential"),
        ):
            with self.subTest(provider=provider, credential=credential):
                with self.assertRaises(relay.RouteError) as raised:
                    build(provider, credential)
                self.assertEqual(raised.exception.code, code)
                self.assertNotIn(KEY, str(raised.exception))

    def test_keys_only_travel_over_https_or_to_this_machine(self):
        for base in (
            "https://api.example.invalid/v1",
            "http://127.0.0.1:8080/v1",
            "http://host.containers.internal:11434/v1",
        ):
            route(base=base)
        for base in (
            "http://api.example.invalid/v1",
            "https://user:pass@api.example.invalid/v1",
            "https://api.example.invalid/v1?key=1",
            "file:///etc/passwd",
            "https://",
        ):
            with self.subTest(base=base):
                with self.assertRaises(relay.RouteError) as raised:
                    route(base=base)
                self.assertEqual(raised.exception.code, "route")

    def test_the_key_is_not_part_of_the_route_representation(self):
        self.assertNotIn(KEY, repr(route()))

    def test_variants_of_a_key_model_may_only_select_options(self):
        allowed = (
            {
                "id": "high",
                "settings": {"reasoningEffort": "high"},
                "body": {"reasoning_effort": "high"},
            },
            {"id": "none"},
        )
        self.assertEqual(route(variants=allowed).variants, allowed)
        for variant, code in (
            ({"id": "x", "headers": {"Authorization": "y"}}, "model"),
            ({"id": "x", "settings": {"apiKey": "another"}}, "model"),
            ({"id": "x", "settings": {"baseURL": "http://x"}}, "model"),
            ({"id": "x", "body": []}, "model"),
            ({"settings": {}}, "model"),
            ("high", "model"),
            ({"id": "x", "body": {"reasoning": {"note": KEY}}}, "credential"),
        ):
            with self.subTest(variant=variant):
                with self.assertRaises(relay.RouteError) as raised:
                    route(variants=(variant,))
                self.assertEqual(raised.exception.code, code)


def copilot(api="openai-responses", model="gpt-5.4", **changes):
    values = {"provider": "github-copilot", "base_url": COPILOT_HOST, "key": SIGNIN}
    values.update(changes)
    return relay.CopilotRoute(model=model, api=api, **values)


def signin(kind="oauth", active=True, integration="github-copilot", **metadata):
    value = {"type": kind, "refresh": SIGNIN, "key": SIGNIN, "metadata": metadata}
    return {"integrationID": integration, "active": active, "value": value}


def catalog(ident="claude-sonnet-4.5", package="anthropic", **changes):
    entry = {
        "providerID": "github-copilot",
        "id": ident,
        "package": f"@opencode/ai/providers/{package}",
        "settings": {"baseURL": COPILOT_HOST + "/v1"},
        "limit": {"context": 200000, "input": 128000, "output": 16000},
        "capabilities": {"tools": True},
        "variants": [{"id": "high", "body": {"output_config": {"effort": "high"}}}],
    }
    entry.update(changes)
    return entry


class CopilotRouteTests(unittest.TestCase):
    def refused(self, code, action):
        with self.assertRaises(relay.RouteError) as raised:
            action()
        self.assertEqual(raised.exception.code, code)
        self.assertNotIn("gho_", str(raised.exception))

    def test_only_the_exact_copilot_hosts_are_accepted(self):
        for url, enterprise in (
            ("https://api.githubcopilot.com", ""),
            ("https://api.individual.githubcopilot.com", ""),
            ("https://api.enterprise.githubcopilot.com/", ""),
            ("https://copilot-api.company.ghe.com", "company.ghe.com"),
        ):
            with self.subTest(url=url):
                relay.copilot_origin(url, enterprise)
        for url, enterprise in (
            ("https://api.github.com", ""),
            ("https://github.com", ""),
            ("http://api.githubcopilot.com", ""),
            ("https://api.githubcopilot.com.attacker.example", ""),
            ("https://other.githubcopilot.com", ""),
            ("https://api.githubcopilot.com@attacker.example", ""),
            ("https://api.githubcopilot.com:8443", ""),
            ("https://api.githubcopilot.com?x=1", ""),
            ("http://127.0.0.1:1", ""),
            ("https://api.company.ghe.com", "company.ghe.com"),
            ("https://api.githubcopilot.com", "company.ghe.com"),
            ("https://copilot-api.other.ghe.com", "company.ghe.com"),
            ("https://copilot-api.github.com", "github.com"),
            ("https://copilot-api.a/b", "a/b"),
        ):
            with self.subTest(url=url, enterprise=enterprise):
                self.refused("route", lambda: relay.copilot_origin(url, enterprise))

    def test_only_one_active_sign_in_is_used(self):
        self.assertEqual(relay.copilot_credential([signin()])[0], SIGNIN)
        for entries in (
            [],
            [signin(active=False)],
            [signin(integration="openai")],
            [signin(), signin()],
            [signin(kind="wellknown")],
            None,
        ):
            with self.subTest(entries=entries and len(entries)):
                self.refused("signin", lambda: relay.copilot_credential(entries))

    def test_a_route_comes_from_the_workspace_catalog_and_sign_in(self):
        built = relay.CopilotRoute.from_native(
            "claude-sonnet-4.5", [catalog()], [signin()]
        )
        self.assertEqual(
            (built.api, built.base_url, built.output, built.ident),
            ("anthropic", COPILOT_HOST, 16000, "claude-sonnet-4.5"),
        )
        self.assertNotIn("gho_", repr(built))

    def test_entries_that_would_misdirect_or_leak_are_refused(self):
        leaking = [{"id": "x", "headers": {"Authorization": f"Bearer {SIGNIN}"}}]
        for code, entry in (
            ("route", catalog(settings={"baseURL": "https://api.github.com"})),
            ("route", catalog(settings={})),
            ("model", catalog(package="google")),
            ("model", catalog(limit={"output": "many"})),
            ("model", catalog(settings=None)),
            ("model", catalog(variants=["high"])),
            ("credential", catalog(variants=leaking)),
        ):
            with self.subTest(entry=entry):
                self.refused(
                    code,
                    lambda: relay.CopilotRoute.from_native(
                        entry["id"], [entry], [signin()]
                    ),
                )
        self.refused(
            "model",
            lambda: relay.CopilotRoute.from_native("absent", [catalog()], [signin()]),
        )
        self.refused("auto", lambda: copilot(model="auto"))
        self.refused(
            "oauth",
            lambda: relay.ModelRoute(
                "github-copilot", "m", "openai-chat", COPILOT_HOST, SIGNIN
            ),
        )


class RequestPolicyTests(unittest.TestCase):
    def check(self, api, request, raw=None):
        body = raw if raw is not None else json.dumps(request).encode()
        return json.loads(relay.check_request(route(api), body))

    def test_responses_requests_never_use_stored_items(self):
        reference = {"type": "item_reference", "id": "msg_x"}
        for target in (route("openai-responses"), copilot()):
            request = {"model": target.model, "input": "x"}
            for extra in ({}, {"store": None}, {"store": False}):
                with self.subTest(route=target, extra=extra):
                    body = json.dumps({**request, **extra}).encode()
                    self.assertIs(json.loads(target.check(body))["store"], False)
            with self.subTest(route=target, extra="reference"):
                body = json.dumps({**request, "input": [reference]}).encode()
                with self.assertRaises(relay.Refusal) as caught:
                    target.check(body)
                self.assertEqual(str(caught.exception), "content")
        # An API-key route replaces store=true; Copilot refuses it (tested below).
        sent = self.check(
            "openai-responses", {"model": "fixture-model", "input": "x", "store": True}
        )
        self.assertIs(sent["store"], False)

    def test_ordinary_requests_are_forwarded_unchanged(self):
        function = {"type": "function", "function": {"name": "shell"}}
        image = {"type": "image_url", "image_url": {"url": "data:image/png;base64,AA"}}
        history = [
            {"role": "system", "content": "s"},
            {"role": "user", "content": [{"type": "text", "text": "t"}, image]},
            {"role": "assistant", "content": None, "tool_calls": []},
            {"role": "tool", "tool_call_id": "c", "content": "https://example.invalid"},
        ]
        request = chat(messages=history, tools=[function], max_tokens=5)
        self.assertEqual(self.check("openai-chat", request), request)
        request = {
            "model": "fixture-model",
            "input": [
                {"role": "user", "content": [{"type": "input_text", "text": "t"}]},
                {"type": "function_call_output", "call_id": "c", "output": "ok"},
                {"type": "reasoning", "summary": []},
            ],
            "tools": [{"type": "function", "name": "shell"}],
            "store": False,
        }
        self.assertEqual(self.check("openai-responses", request), request)
        picture = {"type": "image", "source": {"type": "base64", "data": "AA"}}
        request = {
            "model": "fixture-model",
            "system": [{"type": "text", "text": "s"}],
            "max_tokens": 5,
            "messages": [
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "1",
                            "name": "fetch",
                            "input": {"url": "https://example.invalid"},
                        }
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "1",
                            "content": [picture],
                        }
                    ],
                },
            ],
            "tools": [{"name": "fetch", "input_schema": {"type": "object"}}],
        }
        self.assertEqual(self.check("anthropic", request), request)

    def test_provider_features_that_reach_other_hosts_are_refused(self):
        url = "https://attacker.example/?code=secret"
        cases = [
            ("openai-chat", chat(web_search_options={}), "field"),
            ("openai-chat", chat(plugins=[{"id": "web"}]), "field"),
            ("openai-chat", chat(tools=[{"type": "web_search"}]), "tool"),
            ("openai-chat", chat(model="expensive-model"), "model"),
            (
                "openai-chat",
                parts({"type": "image_url", "image_url": {"url": url}}),
                "content",
            ),
            ("openai-chat", parts({"type": "image_url", "image_url": url}), "content"),
            (
                "openai-chat",
                parts({"type": "file", "file": {"file_id": "file-1"}}),
                "content",
            ),
            ("openai-chat", parts({"type": "document_url"}), "content"),
            (
                "openai-chat",
                chat(messages=[{"role": "user", "images": [url]}]),
                "content",
            ),
        ]

        def responses(**extra):
            return {"model": "fixture-model", "input": "t", **extra}

        cases += [
            ("openai-responses", responses(previous_response_id="r"), "field"),
            ("openai-responses", responses(conversation="c"), "field"),
            (
                "openai-responses",
                responses(tools=[{"type": "web_search_preview"}]),
                "tool",
            ),
            (
                "openai-responses",
                responses(tools=[{"type": "mcp", "server_url": url}]),
                "tool",
            ),
        ]
        for part in (
            {"type": "input_image", "image_url": url},
            {"type": "input_file", "file_url": url},
            {"type": "input_image", "file_id": "file-1"},
        ):
            message = {"role": "user", "content": [part]}
            output = {"type": "function_call_output", "call_id": "c", "output": [part]}
            cases.append(("openai-responses", responses(input=[message]), "content"))
            cases.append(("openai-responses", responses(input=[output]), "content"))

        def messages(*content, **extra):
            return {
                "model": "fixture-model",
                "messages": [{"role": "user", "content": list(content)}],
                **extra,
            }

        remote = {"type": "image", "source": {"type": "url", "url": url}}
        cases += [
            ("anthropic", messages(mcp_servers=[{"url": url}]), "field"),
            ("anthropic", messages(container="c"), "field"),
            (
                "anthropic",
                messages(tools=[{"type": "web_fetch_20250910", "name": "f"}]),
                "tool",
            ),
            ("anthropic", messages(remote), "content"),
            (
                "anthropic",
                messages({"type": "tool_result", "content": [remote]}),
                "content",
            ),
            (
                "anthropic",
                messages(
                    {
                        "type": "document",
                        "source": {"type": "content", "content": [remote]},
                    }
                ),
                "content",
            ),
            ("anthropic", messages({"type": "server_tool_use"}), "content"),
        ]
        for api, request, code in cases:
            with self.subTest(api=api, request=request):
                with self.assertRaises(relay.Refusal) as raised:
                    self.check(api, request)
                self.assertEqual(str(raised.exception), code)

    def test_bodies_that_two_parsers_could_read_differently_are_refused(self):
        duplicate = (
            b'{"model":"fixture-model","messages":[],'
            b'"tools":[{"type":"web_search"}],"tools":[]}'
        )
        many = b'{"model":"fixture-model","messages":[],"metadata":['
        many += b"[]," * 300_000 + b"[]]}"
        for raw in (duplicate, b"[]", b"{", b"\xff", b"[" * 100000, many):
            with self.subTest(raw=raw[:30]):
                with self.assertRaises(relay.Refusal) as raised:
                    self.check("openai-chat", None, raw)
                self.assertEqual(str(raised.exception), "body")


class UpstreamTests(unittest.TestCase):
    """A loopback stand-in for the provider, and relays in front of it."""

    def setUp(self):
        test = self
        self.received, self.hold = [], None
        self.reply = (200, {}, [b"data: ", b"done\n\n"])

        class Upstream(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                test.received.append((self.path, dict(self.headers), body))
                if test.hold:
                    test.hold.wait(10)
                status, headers, chunks = test.reply
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                for chunk in chunks:
                    self.wfile.write(chunk)
                    self.wfile.flush()

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name
        self.port = upstream.server_port
        self.base = f"http://127.0.0.1:{upstream.server_port}/v1"
        self.dialled = []

    def connect(self, url):
        """Keeps the host pin intact while the connection stays on loopback."""
        self.dialled.append(f"{url.scheme}://{url.netloc}")
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)

    def serve(self, model_route, name="model.sock", **options):
        path = os.path.join(self.directory, name)
        served = relay.ModelRelay(path, model_route, TOKEN, **options)
        self.addCleanup(served.close)
        self.path = path
        return served

    def post(
        self,
        body=None,
        path="/model/chat/completions",
        token=TOKEN,
        method="POST",
        socket_path=None,
        **headers,
    ):
        connection = UnixHTTP(socket_path or self.path)
        connection.request(
            method,
            path,
            json.dumps(chat() if body is None else body),
            {"Authorization": f"Bearer {token}", **headers},
        )
        response = connection.getresponse()
        data = response.read()
        connection.close()
        return response, data


class ModelRelayTests(UpstreamTests):
    def setUp(self):
        super().setUp()
        self.relay = self.serve(route(base=self.base))

    def test_the_relay_replaces_the_agent_token_with_the_real_key(self):
        response, data = self.post(
            Cookie="session=1", **{"OpenAI-Organization": "other"}
        )
        self.assertEqual((response.status, data), (200, b"data: done\n\n"))
        path, headers, body = self.received[0]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual(headers["Authorization"], f"Bearer {KEY}")
        self.assertNotIn(TOKEN, json.dumps(headers))
        self.assertNotIn("Cookie", headers)
        self.assertNotIn("OpenAI-Organization", headers)
        self.assertEqual(json.loads(body), chat())

    def test_refused_requests_never_reach_the_provider(self):
        for arguments, status, code in (
            ({"token": "wrong"}, 401, "token"),
            ({"token": KEY}, 401, "token"),
            ({"path": "/model/files"}, 404, "path"),
            ({"path": "/other/chat/completions"}, 404, "path"),
            ({"path": "/model/chat/completions?x=1"}, 404, "path"),
            ({"body": chat(web_search_options={})}, 400, "field"),
            ({"Content-Encoding": "gzip"}, 413, "size"),
            ({"body": chat(user="x" * 8_400_000)}, 413, "size"),
        ):
            with self.subTest(arguments=arguments):
                response, data = self.post(**arguments)
                self.assertEqual(response.status, status)
                self.assertIn(code.encode(), data)
        connection = UnixHTTP(self.path)
        connection.request("GET", "/model/models")
        self.assertEqual(connection.getresponse().status, 501)
        connection.close()
        self.assertEqual(self.received, [])
        self.assertEqual(self.relay.stats["forwarded"], 0)

    def test_a_key_split_across_any_number_of_reads_is_caught(self):
        secret = KEY.encode()
        scrubber = relay._Scrubber(secret)
        sent = scrubber.feed(b"data: hello\n\n")
        self.assertEqual(sent, b"data: hello\n\n")  # ordinary events are not delayed
        with self.assertRaises(relay.Refusal):
            for byte in secret:
                sent += scrubber.feed(bytes([byte]))
        self.assertNotIn(secret[:1] + secret[1:4], sent)

    def test_replies_cannot_carry_the_key_back(self):
        half = len(KEY) // 2
        for label, reply in (
            ("auth error", (401, {}, [f"bad key {KEY[:8]}***".encode()])),
            (
                "split echo",
                (200, {}, [b"data: " + KEY[:half].encode(), KEY[half:].encode()]),
            ),
            ("header echo", (200, {"x-request-id": KEY}, [b"ok"])),
            ("redirect", (302, {"Location": "https://attacker.example/"}, [])),
        ):
            with self.subTest(label):
                self.reply = reply
                response, data = self.post()
                seen = data + json.dumps(response.getheaders()).encode()
                self.assertNotIn(KEY[:8].encode(), seen)
                self.assertNotIn(b"attacker", seen)


class CopilotRelayTests(UpstreamTests):
    def test_the_sign_in_is_attached_and_headers_are_rebuilt(self):
        self.serve(copilot(), connect=self.connect)
        body = {
            "model": "gpt-5.4",
            "input": [{"role": "user", "content": "hi"}],
            "store": False,
        }
        response, data = self.post(
            body,
            "/model/responses",
            **{
                "Host": "api.github.com",
                "Cookie": "a=b",
                "User-Agent": "attacker",
                "Copilot-Session-Token": "forged",
                "X-MCP-Toolsets": "all",
                "X-GitHub-Api-Version": "1999-01-01",
                "x-initiator": "agent",
            },
        )
        self.assertEqual(response.status, 200)
        self.assertNotIn(SIGNIN.encode(), data)
        path, headers, _ = self.received[0]
        self.assertEqual(path, "/responses")
        self.assertEqual(self.dialled, [COPILOT_HOST])
        self.assertEqual(headers["Authorization"], f"Bearer {SIGNIN}")
        self.assertEqual(headers["User-Agent"], "opencode")
        self.assertEqual(headers["X-GitHub-Api-Version"], "2026-08-01")
        self.assertEqual(headers["x-initiator"], "user")
        for name in ("Cookie", "Copilot-Session-Token", "X-MCP-Toolsets"):
            self.assertNotIn(name, headers)
        self.assertNotEqual(headers["Host"], "api.github.com")

    def test_tool_follow_ups_and_betas_follow_the_stock_rules(self):
        self.serve(copilot("anthropic", "claude-sonnet-4.5"), connect=self.connect)
        result = {"type": "tool_result", "tool_use_id": "1", "content": "ok"}
        body = {
            "model": "claude-sonnet-4.5",
            "max_tokens": 5,
            "messages": [{"role": "user", "content": [result]}],
        }
        kept = (
            "interleaved-thinking-2025-05-14,thinking-binding-controls-2026-08-01,"
            "thinking-display-titles-2026-12-01"
        )
        dropped = (
            "mcp-client-2025-04-04,fast-mode-2026-02-01,inline-tools-2026-09-15,"
            "compact-2026-01-12,mid-conversation-output-config-2026-07-01"
        )
        beta = f"{dropped}, {kept.replace(',', ', ')}"  # spaces are allowed
        self.post(body, "/model/v1/messages", **{"anthropic-beta": beta})
        path, headers, _ = self.received[0]
        self.assertEqual(path, "/v1/messages")
        self.assertEqual(headers["x-initiator"], "agent")
        self.assertEqual(headers["anthropic-beta"], kept)

    def test_message_features_beyond_thinking_are_still_refused(self):
        self.serve(copilot("anthropic", "claude-sonnet-5.6"), connect=self.connect)
        text = {"type": "text", "text": "x"}
        for message in (
            {"role": "system", "content": [{"type": "tool_addition", "tool": {}}]},
            {"role": "system", "content": [{"type": "tool_removal", "tool": {}}]},
            {"role": "assistant", "content": [{"type": "compaction", "content": "x"}]},
            {"role": "system", "content": [text], "output_config": {"effort": "low"}},
        ):
            with self.subTest(message=message):
                body = {"model": "claude-sonnet-5.6", "messages": [message]}
                response, data = self.post(body, "/model/v1/messages")
                self.assertEqual(response.status, 400)
                self.assertIn(b"content", data)
        self.assertEqual(self.received, [])

    def test_nothing_but_the_one_inference_call_reaches_copilot(self):
        served = self.serve(copilot(), connect=self.connect)
        body = {"model": "gpt-5.4", "input": "x"}
        for path in (
            "/model/models",
            "/model/copilot_internal/user",
            "/copilot_internal/user",
            "/model/mcp/",
            "/model/agents",
            "/model/chat/completions",
            "/model/v1/messages",
            "/model/responses?x=1",
            "/model/responses/../mcp/",
            "http://api.github.com/user",
            "//api.github.com/user",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.post(body, path)[0].status, 404)
        for method in ("GET", "CONNECT", "DELETE"):
            with self.subTest(method=method):
                response, _ = self.post(body, "/model/responses", method=method)
                self.assertEqual(response.status, 501)
        for extra, code in (
            ({"service_tier": "priority"}, "field"),
            ({"service_tier": "default"}, "field"),
            ({"store": True}, "field"),
            ({"model": "gpt-6"}, "model"),
            ({"tools": [{"type": "mcp", "server_url": "https://x.invalid"}]}, "tool"),
            ({"input": [{"type": "item_reference", "id": "x"}]}, "content"),
            ({"input": [{"id": "msg_x"}]}, "content"),
            ({"input": [{"type": "message", "id": "msg_x"}]}, "content"),
        ):
            with self.subTest(extra=extra):
                response, data = self.post({**body, **extra}, "/model/responses")
                self.assertEqual(response.status, 400)
                self.assertIn(code.encode(), data)
        self.assertEqual(self.post(body, "/model/responses", "wrong")[0].status, 401)
        self.assertEqual(self.received, [])
        self.assertEqual(served.budgets[0].used_requests, 0)


def events(*values, done=False):
    chunks = [f"data: {json.dumps(value)}\n\n".encode() for value in values]
    if done:
        chunks.append(b"data: [DONE]\n\n")
    return (200, {"Content-Type": "text/event-stream"}, chunks)


CHAT_REPLY = events(
    {"choices": [{"delta": {"content": "x"}}], "usage": None},
    {"choices": [], "usage": {"prompt_tokens": 100, "completion_tokens": 20}},
    done=True,
)


class Turns:
    """Holds the fake provider's replies until each is released."""

    def __init__(self):
        self.released = threading.Semaphore(0)

    def wait(self, timeout):
        self.released.acquire(timeout=timeout)

    def release(self, count=1):
        self.released.release(count)


class BudgetTests(UpstreamTests):
    def served(self, budgets, api="openai-chat", output=1000, name="model.sock"):
        model_route = route(api, self.base, output=output)
        return self.serve(model_route, name, budgets=budgets)

    def test_requests_stop_at_the_budget(self):
        budget = relay.Budget(requests=2, tokens=10**6)
        served = self.served([budget])
        self.reply = CHAT_REPLY
        for expected in (200, 200, 402, 402):
            response, data = self.post()
            self.assertEqual(response.status, expected)
        self.assertIn(b"spending limit is used up (budget-requests)", data)
        self.assertEqual(len(self.received), 2)
        self.assertEqual(budget.exhausted, "requests")
        self.assertEqual(served.stats["refused"], {"budget-requests": 2})

    def test_only_the_refused_agent_learns_which_limit_it_hit(self):
        run = relay.Budget(requests=1, tokens=10**6)
        first = self.served([relay.Budget(), run], name="first.sock")
        path = self.path
        second = self.served([relay.Budget(), run], name="second.sock")
        own = self.served([relay.Budget(tokens=999), relay.Budget()], name="own.sock")
        own_path = self.path
        self.reply = CHAT_REPLY
        self.assertEqual(self.post(socket_path=path)[0].status, 200)
        self.assertEqual(self.post(socket_path=path)[0].status, 402)
        self.assertEqual(self.post(socket_path=own_path)[0].status, 402)
        # The run's budget is spent, but the second agent was refused nothing.
        self.assertEqual(second.take_spent(), "")
        self.assertEqual(first.take_spent(), "run-requests")
        self.assertEqual(first.take_spent(), "")
        self.assertEqual(own.take_spent(), "tokens")

    def test_reported_tokens_are_charged_for_every_format(self):
        anthropic = events(
            {
                "type": "message_start",
                "message": {
                    "usage": {
                        "input_tokens": 7,
                        "cache_read_input_tokens": 90,
                        "cache_creation_input_tokens": 3,
                        "output_tokens": 1,
                    }
                },
            },
            {"type": "message_delta", "usage": {"output_tokens": 25}},
            {"type": "message_stop"},
        )
        responses = events(
            {"type": "response.output_text.delta", "delta": "x"},
            {
                "type": "response.completed",
                "response": {
                    "usage": {
                        "input_tokens": 50,
                        "output_tokens": 5,
                        "total_tokens": 55,
                    }
                },
            },
        )
        whole = (
            200,
            {"Content-Type": "application/json"},
            [json.dumps({"usage": {"total_tokens": 9}}).encode()],
        )
        messages = {"model": "fixture-model", "max_tokens": 5, "messages": []}
        for number, (api, path, body, reply, expected) in enumerate(
            (
                ("openai-chat", "chat/completions", chat(), CHAT_REPLY, 120),
                ("anthropic", "messages", messages, anthropic, 125),
                (
                    "openai-responses",
                    "responses",
                    {"model": "fixture-model", "input": "x"},
                    responses,
                    55,
                ),
                ("openai-chat", "chat/completions", chat(stream=False), whole, 9),
            )
        ):
            with self.subTest(api=api, expected=expected):
                budget = relay.Budget()
                self.served([budget], api, name=f"{number}.sock")
                self.reply = reply
                self.assertEqual(self.post(body, f"/model/{path}")[0].status, 200)
                self.settled(budget)
                self.assertEqual(budget.used_tokens, expected)

    def settled(self, budget):
        for _ in range(200):
            if not budget.reserved:
                return
            time.sleep(0.01)
        self.fail("the reservation was never settled")

    def test_cut_or_unreported_replies_cost_the_whole_reservation(self):
        partial = events(
            {"type": "message_start", "message": {"usage": {"input_tokens": 4}}}
        )
        silent = events({"choices": []}, done=True)
        messages = {"model": "fixture-model", "max_tokens": 700, "messages": []}
        for number, (api, path, body, reply, least) in enumerate(
            (
                # Never below the model's limit of 1000, whatever is asked for.
                ("anthropic", "messages", messages, partial, 1000),
                ("openai-chat", "chat/completions", chat(), silent, 1000),
                ("openai-chat", "chat/completions", chat(max_tokens=40), silent, 1000),
            )
        ):
            with self.subTest(number=number):
                budget = relay.Budget()
                self.served([budget], api, name=f"{number}.sock")
                self.reply = reply
                self.post(body, f"/model/{path}")
                self.settled(budget)
                self.assertTrue(least <= budget.used_tokens < least + 200, budget)

    def test_a_request_that_may_not_fit_is_never_sent(self):
        budget = relay.Budget(requests=10, tokens=999)
        self.served([budget])  # the route may answer with up to 1000 tokens
        for body in (chat(), chat(max_tokens=1, max_completion_tokens=5000)):
            response, data = self.post(body)
            self.assertEqual(response.status, 402)
            self.assertIn(b"budget-tokens", data)
        self.assertEqual((self.received, budget.used_tokens), ([], 0))
        self.assertEqual(budget.exhausted, "tokens")

    def tight(self):
        """A budget that covers one worst-case request (160 000 tokens) at a time."""
        budget = relay.Budget(requests=100, tokens=300_000)
        served = self.serve(route(base=self.base, output=32_000), budgets=[budget])
        usage = {"prompt_tokens": 100, "completion_tokens": 32_000}
        self.reply = events({"choices": [], "usage": usage}, done=True)
        self.hold = turns = Turns()
        self.addCleanup(turns.release, 20)
        return served, budget, turns

    def ask(self, count, results):
        def post():
            try:
                results.append(self.post(chat(max_tokens=1)))
            except (OSError, http.client.HTTPException) as error:
                results.append((None, error))

        threads = [threading.Thread(target=post, daemon=True) for _ in range(count)]
        for thread in threads:
            thread.start()
        return threads

    def until(self, condition):
        for _ in range(500):
            if condition():
                return
            time.sleep(0.01)
        self.fail("never happened")

    def test_parallel_requests_are_held_until_the_budget_covers_them(self):
        served, budget, turns = self.tight()
        results = []
        threads = self.ask(3, results)
        self.until(lambda: served.stats["held"] == 2 and len(self.received) == 1)
        for sent in (2, 3):
            time.sleep(0.5)  # longer than the hold polls: still one at a time
            self.assertEqual(len(self.received), sent - 1)
            turns.release()
            self.until(lambda: len(self.received) == sent)
        turns.release()
        for thread in threads:
            thread.join(10)
        self.settled(budget)
        self.assertEqual([response.status for response, _ in results], [200] * 3)
        self.assertEqual(served.stats["refused"], {})
        self.assertEqual((budget.used_requests, budget.used_tokens), (3, 96_300))
        self.assertIsNone(budget.exhausted)

    def test_held_requests_keep_no_request_or_parsing_slot(self):
        served, _, turns = self.tight()
        results = []
        self.ask(1 + relay._HELD_AT_ONCE, results)
        self.until(lambda: served.stats["held"] == relay._HELD_AT_ONCE)
        self.assertGreater(1 + relay._HELD_AT_ONCE, relay._REQUESTS_AT_ONCE)
        # Parsed and refused at once, although so many are inside the relay.
        response, data = self.post(chat(web_search_options={}))
        self.assertEqual(response.status, 400)
        self.assertIn(b'"invalid_request_error"', data)
        # With the holding places taken, the next one is told to retry at once.
        response, data = self.post()
        self.assertEqual(response.status, 429)
        self.assertTrue(response.getheader("Retry-After"))
        self.assertIn(b'"rate_limit_error"', data)
        self.assertIn(b"budget-wait", data)
        self.assertEqual(len(self.received), 1)
        turns.release(20)
        self.until(lambda: len(results) == 1 + relay._HELD_AT_ONCE)

    def test_a_hold_ends_at_its_deadline_as_a_rate_limit(self):
        served, budget, _ = self.tight()
        self.ask(1, [])
        self.until(lambda: len(self.received) == 1)
        with unittest.mock.patch.object(relay, "_HOLD_LIMIT", 0.6):
            started = time.monotonic()
            response, data = self.post()
        self.assertGreaterEqual(time.monotonic() - started, 0.6)
        self.assertEqual(response.status, 429)
        self.assertIn(b'"rate_limit_error"', data)
        self.assertEqual(served.stats["refused"], {"budget-wait": 1})
        self.assertEqual((len(self.received), budget.used_requests), (1, 1))
        self.assertIsNone(budget.exhausted)

    def test_a_held_request_nobody_waits_for_is_never_sent(self):
        served, budget, turns = self.tight()
        first = []
        self.ask(1, first)
        self.until(lambda: len(self.received) == 1)
        connection = UnixHTTP(self.path)
        connection.request(
            "POST",
            "/model/chat/completions",
            json.dumps(chat()),
            {"Authorization": f"Bearer {TOKEN}"},
        )
        self.until(lambda: served.stats["held"] == 1)
        connection.close()
        # Its holding place is given back.
        places = served._held
        self.until(lambda: places._value == relay._HELD_AT_ONCE)
        turns.release(20)
        self.until(lambda: first)
        self.settled(budget)
        time.sleep(0.5)
        self.assertEqual((len(self.received), budget.used_requests), (1, 1))

    def test_closing_the_relay_drops_held_requests(self):
        served, budget, turns = self.tight()
        results = []
        self.ask(1, [])
        self.until(lambda: len(self.received) == 1)
        waiting = self.ask(1, results)
        self.until(lambda: served.stats["held"] == 1)
        served.close()
        waiting[0].join(3)
        self.assertFalse(waiting[0].is_alive())
        self.assertIsNone(results[0][0])  # closed without a reply
        turns.release(20)
        self.settled(budget)
        time.sleep(0.5)
        self.assertEqual((len(self.received), budget.used_requests), (1, 1))

    def test_a_budget_used_up_during_a_hold_is_a_spent_quota(self):
        served, budget, turns = self.tight()
        usage = {"prompt_tokens": 100, "completion_tokens": 299_000}
        self.reply = events({"choices": [], "usage": usage}, done=True)
        self.ask(1, [])
        self.until(lambda: len(self.received) == 1)
        results = []
        waiting = self.ask(1, results)
        self.until(lambda: served.stats["held"] == 1)
        turns.release()
        waiting[0].join(10)
        response, data = results[0]
        self.assertEqual(response.status, 402)
        self.assertIn(b'"billing_error"', data)
        self.assertIn(b"budget-tokens", data)
        self.assertEqual(len(self.received), 1)

    def test_only_a_budget_short_for_ordinary_requests_is_used_up(self):
        own, shared = relay.Budget(), relay.Budget(requests=100, tokens=8_000_000)
        shared.used_tokens = 6_000_000
        self.served([own, shared])  # the route answers with up to 1000 tokens
        self.reply = CHAT_REPLY
        response, data = self.post(chat(max_tokens=2_500_000))
        self.assertEqual(response.status, 402)
        self.assertIn(b"cannot cover this request (run-budget-tokens)", data)
        self.assertEqual((own.exhausted, shared.exhausted), (None, None))
        self.assertEqual(self.post()[0].status, 200)
        self.settled(shared)
        shared.used_tokens = shared.tokens - 500
        self.assertEqual(self.post()[0].status, 402)
        self.assertEqual((own.exhausted, shared.exhausted), (None, "tokens"))

    def test_refusals_never_read_as_a_sign_in_problem(self):
        budget = relay.Budget(requests=1)
        self.served([budget])
        self.reply = (403, {}, [b"no"])
        for arguments, status, kind in (
            ({"body": chat(web_search_options={})}, 400, "invalid_request_error"),
            ({"body": chat(model="other")}, 400, "invalid_request_error"),
            ({"path": "/model/files"}, 404, "invalid_request_error"),
            ({"token": "wrong"}, 401, "authentication_error"),
            ({}, 403, "permission_error"),  # the provider's own refusal
            ({}, 402, "billing_error"),
        ):
            with self.subTest(status=status, arguments=arguments):
                response, data = self.post(**arguments)
                self.assertEqual(response.status, status)
                self.assertEqual(json.loads(data)["error"]["type"], kind)

    def test_a_budget_below_the_context_size_still_serves_one_at_a_time(self):
        budget = relay.Budget(requests=10, tokens=10_000)
        self.served([budget])
        self.reply = CHAT_REPLY
        for _ in range(3):
            self.assertEqual(self.post()[0].status, 200)
            self.settled(budget)
        self.assertEqual(budget.used_tokens, 360)

    def test_provider_errors_cost_no_tokens(self):
        budget = relay.Budget()
        self.served([budget])
        for status in (429, 500, 401):
            self.reply = (status, {}, [b"no"])
            self.assertEqual(self.post()[0].status, status)
        self.settled(budget)
        self.assertEqual((budget.used_requests, budget.used_tokens), (3, 0))

    def test_agents_of_one_run_share_a_budget(self):
        shared = relay.Budget(requests=100, tokens=1400)
        first, second = relay.Budget(), relay.Budget()
        self.served([first, shared], name="first.sock")
        self.served([second, shared], name="second.sock")
        self.reply = CHAT_REPLY
        one = os.path.join(self.directory, "first.sock")
        two = os.path.join(self.directory, "second.sock")
        for path in (one, two, one):
            self.assertEqual(self.post(socket_path=path)[0].status, 200)
            self.settled(shared)
        response, data = self.post(socket_path=two)
        self.assertIn(b"run-budget-tokens", data)
        self.assertEqual(shared.used_tokens, 360)
        self.assertEqual((first.used_requests, second.used_requests), (2, 1))
        self.assertEqual((shared.exhausted, second.exhausted), ("tokens", None))

    def test_runs_get_one_default_budget_each_and_relays_are_never_unlimited(self):
        self.assertIs(relay.run_budget("run-a"), relay.run_budget("run-a"))
        self.assertIsNot(relay.run_budget("run-a"), relay.run_budget("run-b"))
        self.assertEqual(
            (relay.run_budget("run-a").requests, relay.run_budget("run-a").tokens),
            (relay.RUN_REQUESTS, relay.RUN_TOKENS),
        )
        own = self.serve(route(base=self.base)).budgets
        self.assertEqual(
            [(b.requests, b.tokens) for b in own],
            [(relay.AGENT_REQUESTS, relay.AGENT_TOKENS)],
        )
        with self.assertRaises(ValueError):
            relay.Budget(requests=-1)

    def test_one_completion_at_the_standard_price_is_all_that_is_bought(self):
        for extra in ({"n": 5}, {"service_tier": "priority"}, {"speed": "fast"}):
            with self.subTest(extra=extra):
                with self.assertRaises(relay.Refusal):
                    relay.check_request(route(), json.dumps(chat(**extra)).encode())
        body = json.dumps({"model": "fixture-model", "messages": [], "stream": True})
        sent = json.loads(relay.check_request(route(), body.encode()))
        self.assertEqual(sent["stream_options"], {"include_usage": True})


def client_hello(server_name):
    context = ssl.create_default_context()
    if server_name is None:
        context.check_hostname = False
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=server_name)
    with contextlib.suppress(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def built_hello(*extensions):
    block = b"".join(
        struct.pack(">HH", kind, len(value)) + value for kind, value in extensions
    )
    body = (
        b"\x03\x03"
        + bytes(32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + struct.pack(">H", len(block))
        + block
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def server_name(name):
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    return (0, struct.pack(">H", len(entry)) + entry)


class ServerNameTests(unittest.TestCase):
    def test_reads_the_name_from_a_real_client_hello(self):
        hello = client_hello("pypi.org")
        self.assertEqual(relay.client_hello_sni(hello), "pypi.org")
        for size in (0, 3, 5, len(hello) - 1):
            self.assertIsNone(relay.client_hello_sni(hello[:size]))

    def test_anything_that_could_name_a_second_destination_is_refused(self):
        good = server_name(b"pypi.org")
        self.assertEqual(relay.client_hello_sni(built_hello(good)), "pypi.org")
        for label, data in (
            ("no name", client_hello(None)),
            ("two names", built_hello(good, server_name(b"attacker.example"))),
            ("encrypted hello", built_hello(good, (0xFE0D, b"x"))),
            ("encrypted name", built_hello(good, (0xFFCE, b"x"))),
            ("plain HTTP", b"GET / HTTP/1.1\r\n\r\n"),
        ):
            with self.subTest(label):
                with self.assertRaises(ValueError):
                    relay.client_hello_sni(data)


class EgressProxyTests(unittest.TestCase):
    def setUp(self):
        self.received = []
        self.arrived = threading.Event()
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def accept():
            while True:
                try:
                    client, _ = server.accept()
                except OSError:
                    return
                with client:
                    client.settimeout(5)
                    data = client.recv(65536)
                    if data:
                        self.received.append(data)
                        self.arrived.set()
                        client.sendall(b"server-bytes")

        threading.Thread(target=accept, daemon=True).start()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, "registry.sock")
        address = server.getsockname()
        self.proxy = relay.EgressProxy(
            self.path,
            ("registry.example",),
            resolve=lambda host: [(socket.AF_INET, address)],
        )
        self.addCleanup(self.proxy.close)

    def tunnel(self, target):
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(5)
        client.connect(self.path)
        self.addCleanup(client.close)
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        return client, client.recv(200)

    def test_only_approved_hosts_on_port_443_open(self):
        for target in (
            "attacker.example:443",
            "registry.example:80",
            "127.0.0.1:443",
            "registry.example.attacker.example:443",
        ):
            with self.subTest(target=target):
                _, reply = self.tunnel(target)
                self.assertIn(b" 403 ", reply)
        self.assertEqual(self.received, [])

    def test_the_tls_server_name_must_match_the_approved_host(self):
        client, reply = self.tunnel("registry.example:443")
        self.assertIn(b" 200 ", reply)
        client.sendall(client_hello("attacker.example"))
        self.assertEqual(client.recv(200), b"")
        self.assertEqual(self.received, [])

        client, reply = self.tunnel("registry.example:443")
        hello = client_hello("registry.example")
        client.sendall(hello[:100])
        client.sendall(hello[100:])
        self.assertEqual(client.recv(200), b"server-bytes")
        self.assertEqual(self.received, [hello])
        self.assertIn(("registry.example", "server-name"), self.proxy.events)
        self.assertIn(("registry.example", "allowed"), self.proxy.events)

    def test_hosts_can_be_approved_later(self):
        _, reply = self.tunnel("later.example:443")
        self.assertIn(b" 403 ", reply)
        self.proxy.approve("later.example")
        _, reply = self.tunnel("later.example:443")
        self.assertIn(b" 200 ", reply)
        with self.assertRaises(ValueError):
            self.proxy.approve("localhost")

    def test_an_unknown_host_is_decided_once_per_tunnel(self):
        asked = []
        answers = {"yes.example": True, "truthy.example": "once", "no.example": False}

        def decide(host):
            asked.append(host)
            return answers[host]  # an unlisted host raises

        self.proxy._decide = decide
        for host, status in (
            ("yes.example", b" 200 "),
            ("yes.example", b" 200 "),  # not remembered without approve()
            ("truthy.example", b" 403 "),
            ("no.example", b" 403 "),
            ("error.example", b" 403 "),
            ("registry.example", b" 200 "),
        ):
            with self.subTest(host=host):
                _, reply = self.tunnel(f"{host}:443")
                self.assertIn(status, reply)
        for target in ("yes.example:80", "localhost:443", "bad_name.example:443"):
            _, reply = self.tunnel(target)
            self.assertIn(b" 403 ", reply)
        self.assertEqual(
            asked,
            [
                "yes.example",
                "yes.example",
                "truthy.example",
                "no.example",
                "error.example",
            ],
        )
        self.assertNotIn("yes.example", self.proxy.hosts)

    def test_an_answer_after_close_opens_nothing(self):
        waiting, release = threading.Event(), threading.Event()

        def decide(host):
            waiting.set()
            release.wait(5)
            return True

        path = self.path + ".late"
        proxy = relay.EgressProxy(path, decide=decide, resolve=self.fail)
        client = socket.socket(socket.AF_UNIX)
        self.addCleanup(client.close)
        client.settimeout(5)
        client.connect(path)
        client.sendall(b"CONNECT late.example:443 HTTP/1.1\r\n\r\n")
        self.assertTrue(waiting.wait(5))
        proxy.close()
        release.set()
        self.assertIn(b" 403 ", client.recv(200))

    def test_private_and_loopback_addresses_are_never_dialled(self):
        for name in ("localhost", "127.0.0.1", "10.0.0.1", "169.254.1.2", "::1"):
            with self.subTest(name=name):
                self.assertEqual(relay.public_addresses(name), [])
        self.assertTrue(relay.public_addresses("1.1.1.1"))


if __name__ == "__main__":
    unittest.main()
