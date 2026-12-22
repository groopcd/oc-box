"""Coordinator-side network for sandboxed Factory agents.

An agent has no network. The only ways out are Unix sockets served here, outside
the sandbox:

* ``ModelRelay``: one model of one provider. It holds the API key, rebuilds every
  request and refuses provider features that would reach other hosts.
* ``EgressProxy``: HTTPS CONNECT to an explicit host list, used for the package
  registries while dependencies are prepared. Hosts can be approved later, or
  decided when an agent first asks for them.

Nothing here logs request or response content.
"""

import contextlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

if __package__:
    from .factory_sandbox import pipe_sockets
else:
    from factory_sandbox import pipe_sockets


ROUTE = "model"
REGISTRY_HOSTS = ("pypi.org", "files.pythonhosted.org", "registry.npmjs.org")
# Subscription sign-ins need a token exchange the relay does not perform yet.
OAUTH_PROVIDERS = frozenset({"github-copilot", "github-copilot-enterprise"})
_LOCAL_HOSTS = frozenset(
    {"127.0.0.1", "::1", "localhost", "host.containers.internal", "169.254.1.2"}
)
_PROVIDER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}")
_KEY = re.compile(r"[!-~]{1,4096}")
_HOST = re.compile(r"(?=.{1,253}\Z)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+")

_BODY_LIMIT = 32 * 1024 * 1024
_REPLY_LIMIT = 64 * 1024 * 1024
_REQUESTS_AT_ONCE = 8
_TUNNELS_AT_ONCE = 64

REASONS = {
    "oauth": "Factory agents cannot use OAuth sign-ins such as GitHub Copilot yet. "
    "Choose a model that has an API key.",
    "credential": "Factory agents need an API key for the chosen model.",
    "route": "The model endpoint must be HTTPS, or HTTP on this machine.",
    "model": "The model reference is not valid.",
}


class RouteError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(REASONS[code])


@dataclass(frozen=True)
class _Api:
    package: str
    paths: tuple
    fields: frozenset
    tool_types: frozenset


def _words(text):
    return frozenset(text.split())


# Request fields are an allowlist: a provider feature this list does not know,
# such as remote MCP servers or web search, is refused rather than forwarded.
APIS = {
    "openai-chat": _Api(
        "aisdk:@ai-sdk/openai-compatible",
        ("/chat/completions",),
        _words(
            "model messages tools tool_choice parallel_tool_calls stream "
            "stream_options temperature top_p top_k min_p max_tokens "
            "max_completion_tokens n stop presence_penalty frequency_penalty "
            "repetition_penalty seed response_format reasoning_effort reasoning "
            "thinking enable_thinking thinking_budget chat_template_kwargs "
            "logit_bias logprobs top_logprobs user store metadata verbosity "
            "prompt_cache_key prompt_cache_retention safety_identifier service_tier"
        ),
        frozenset({"function", "custom"}),
    ),
    "openai-responses": _Api(
        "aisdk:@ai-sdk/openai",
        ("/responses",),
        _words(
            "model input instructions tools tool_choice parallel_tool_calls stream "
            "stream_options temperature top_p max_output_tokens max_tool_calls "
            "reasoning text include store prompt_cache_key prompt_cache_retention "
            "service_tier truncation metadata safety_identifier user top_logprobs"
        ),
        frozenset({"function", "custom"}),
    ),
    "anthropic": _Api(
        "aisdk:@ai-sdk/anthropic",
        ("/messages", "/messages/count_tokens"),
        _words(
            "model messages system max_tokens tools tool_choice stream temperature "
            "top_p top_k stop_sequences metadata thinking output_config "
            "output_format service_tier context_management cache_control speed"
        ),
        frozenset({None, "custom"}),
    ),
}


@dataclass(frozen=True)
class ModelRoute:
    """One model and the key that pays for it. The key never enters a sandbox."""

    provider: str
    model: str
    api: str
    base_url: str
    key: str = field(repr=False)
    context: int = 128000
    output: int = 32000

    def __post_init__(self):
        if self.provider in OAUTH_PROVIDERS:
            raise RouteError("oauth")
        if (
            self.api not in APIS
            or not _PROVIDER.fullmatch(self.provider)
            or not _MODEL.fullmatch(self.model)
        ):
            raise RouteError("model")
        if not isinstance(self.key, str) or not _KEY.fullmatch(self.key):
            raise RouteError("credential")
        try:
            url = urlsplit(self.base_url)
            url.port
        except ValueError:
            raise RouteError("route") from None
        if (
            not url.hostname
            or url.username
            or url.password
            or url.query
            or url.fragment
            or not (
                url.scheme == "https"
                or (url.scheme == "http" and url.hostname in _LOCAL_HOSTS)
            )
        ):
            raise RouteError("route")

    @classmethod
    def from_credential(cls, provider, model, api, base_url, credential, **limits):
        """Accept a native ``{"type": "api", "key": ...}`` record and nothing else."""
        kind = credential.get("type") if isinstance(credential, dict) else None
        if provider in OAUTH_PROVIDERS or kind == "oauth":
            raise RouteError("oauth")
        if kind != "api":
            raise RouteError("credential")
        return cls(provider, model, api, base_url, credential.get("key"), **limits)


# ---- request validation ------------------------------------------------------
class Refusal(ValueError):
    """Why a request was not forwarded; the code carries no request content."""


def _require(condition, code="content"):
    if not condition:
        raise Refusal(code)


def _unique(pairs):
    value = dict(pairs)
    _require(len(value) == len(pairs), "body")
    return value


def _inline(value):
    """A URL field may only carry its own bytes; a provider fetches any other."""
    _require(isinstance(value, str) and value.startswith("data:"))


def _objects(value):
    _require(isinstance(value, list) and all(isinstance(i, dict) for i in value))
    return value


_MESSAGE_FIELDS = _words(
    "role content name tool_calls tool_call_id refusal reasoning reasoning_content "
    "reasoning_details reasoning_text reasoning_opaque function_call cache_control"
)


def _check_chat(request):
    for message in _objects(request.get("messages")):
        _require(message.keys() <= _MESSAGE_FIELDS)
        content = message.get("content")
        if content is None or isinstance(content, str):
            continue
        for part in _objects(content):
            kind = part.get("type")
            _require(kind in ("text", "refusal", "image_url", "input_audio", "file"))
            if kind == "image_url":
                image = part.get("image_url")
                _inline(image.get("url") if isinstance(image, dict) else image)
            elif kind == "file":
                attached = part.get("file")
                _require(isinstance(attached, dict) and "file_id" not in attached)
                _inline(attached.get("file_data"))
            else:
                _require("url" not in part and "image_url" not in part)


def _check_response_parts(content):
    if content is None or isinstance(content, str):
        return
    for part in _objects(content):
        kind = part.get("type")
        _require(
            kind
            in ("input_text", "output_text", "refusal", "input_image", "input_file")
        )
        _require("file_id" not in part and "file_url" not in part)
        if kind == "input_image":
            _inline(part.get("image_url"))
        elif kind == "input_file":
            _inline(part.get("file_data"))


def _check_responses(request):
    items = request.get("input")
    if isinstance(items, str):
        return
    for item in _objects(items):
        kind = item.get("type", "message")
        if kind == "message":
            _check_response_parts(item.get("content"))
        elif kind in ("function_call_output", "custom_tool_call_output"):
            _check_response_parts(item.get("output"))
        else:
            _require(
                kind
                in ("function_call", "custom_tool_call", "reasoning", "item_reference")
            )


def _check_blocks(content, depth=0):
    if content is None or isinstance(content, str):
        return
    _require(depth < 4)
    for block in _objects(content):
        kind = block.get("type")
        if kind in ("image", "document"):
            source = block.get("source")
            _require(isinstance(source, dict))
            accepted = ("base64",) if kind == "image" else ("base64", "text", "content")
            _require(source.get("type") in accepted and "url" not in source)
            if source.get("type") == "content":
                _check_blocks(source.get("content"), depth + 1)
        elif kind == "tool_result":
            _check_blocks(block.get("content"), depth + 1)
        else:
            _require(kind in ("text", "tool_use", "thinking", "redacted_thinking"))


def _check_anthropic(request):
    _check_blocks(request.get("system"))
    for message in _objects(request.get("messages")):
        _require(message.keys() <= {"role", "content"})
        _check_blocks(message.get("content"))


_CHECKS = {
    "openai-chat": _check_chat,
    "openai-responses": _check_responses,
    "anthropic": _check_anthropic,
}


def check_request(route, body):
    """Return the canonical request to forward, or refuse it.

    Forwarding a re-serialized copy means the provider parses exactly what was
    checked here.
    """
    api = APIS[route.api]
    try:
        request = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
        _require(isinstance(request, dict), "body")
        _require(request.keys() <= api.fields, "field")
        _require(request.get("model") == route.model, "model")
        tools = request.get("tools")
        if tools is not None:
            for tool in _objects(tools):
                _require(tool.get("type") in api.tool_types, "tool")
        _CHECKS[route.api](request)
        return json.dumps(request, separators=(",", ":")).encode()
    except Refusal:
        raise
    except (ValueError, TypeError, RecursionError):
        raise Refusal("body") from None


class _Scrubber:
    """Stop a reply that repeats the key, even when split across two reads."""

    def __init__(self, secret):
        self.secret, self.held = secret, b""

    def feed(self, chunk):
        data = self.held + chunk
        if self.secret in data:
            raise Refusal("echo")
        keep = 0
        for size in range(min(len(self.secret) - 1, len(data)), 0, -1):
            if data.endswith(self.secret[:size]):
                keep = size
                break
        self.held = data[len(data) - keep :]
        return data[: len(data) - keep]


# ---- servers ------------------------------------------------------------------
def unix_listener(path):
    """Bind below a directory descriptor so long workspace paths still work."""
    directory, name = os.path.split(path)
    descriptor = os.open(directory, os.O_PATH | os.O_DIRECTORY)
    listener = socket.socket(socket.AF_UNIX)
    try:
        listener.bind(f"/proc/self/fd/{descriptor}/{name}")
        os.chmod(f"/proc/self/fd/{descriptor}/{name}", 0o600)
        listener.listen(64)
    except OSError:
        listener.close()
        raise
    finally:
        os.close(descriptor)
    return listener


class _Server:
    def __init__(self, path, connections):
        self.path = str(path)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.path)
        self._listener = unix_listener(self.path)
        self._slots = threading.BoundedSemaphore(connections)
        self._lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._client, args=(client,), daemon=True).start()

    def _client(self, client):
        held = self._slots.acquire(blocking=False)
        try:
            # An agent controls these bytes: failures are dropped, never printed.
            with contextlib.suppress(Exception):
                self.handle(client, held)
        finally:
            if held:
                self._slots.release()
            client.close()

    def close(self):
        with contextlib.suppress(OSError):
            self._listener.shutdown(socket.SHUT_RDWR)
        self._listener.close()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.path)


class _ModelHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 120

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.server.forward(self)


class ModelRelay(_Server):
    """Serve one ``ModelRoute`` to one agent, identified by its own token."""

    def __init__(self, path, route, token):
        self.route, self._token = route, token.encode()
        # "cut" counts replies ended early, for example by an interrupted session.
        self.stats = {"forwarded": 0, "cut": 0, "refused": {}}
        super().__init__(path, _REQUESTS_AT_ONCE * 2)
        self._requests = threading.BoundedSemaphore(_REQUESTS_AT_ONCE)

    def handle(self, client, held):
        if held:
            _ModelHandler(client, "", self)

    def _count(self, code=None):
        with self._lock:
            if code is None:
                self.stats["forwarded"] += 1
            else:
                refused = self.stats["refused"]
                refused[code] = refused.get(code, 0) + 1

    def _discard_body(self, handler):
        """Read what is left, so the refusal arrives instead of a broken pipe."""
        length = handler.headers.get("Content-Length") or ""
        left = int(length) if re.fullmatch(r"[0-9]{1,9}", length) else 0
        left = min(left, _BODY_LIMIT)
        while left > 0 and (chunk := handler.rfile.read(min(left, 65536))):
            left -= len(chunk)
        handler.unread = False

    def _fail(self, handler, status, code):
        self._count(code)
        if handler.unread:
            self._discard_body(handler)
        body = json.dumps(
            {"error": {"message": f"oc-box relay refused the request: {code}"}}
        ).encode()
        handler.send_response_only(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.wfile.write(body)

    def _authorized(self, headers):
        offered = headers.get("x-api-key") or ""
        authorization = headers.get("Authorization") or ""
        if authorization.startswith("Bearer "):
            offered = authorization[len("Bearer ") :]
        return hmac.compare_digest(offered.encode("utf-8", "replace"), self._token)

    def forward(self, handler):
        handler.close_connection, handler.unread = True, True
        if not self._requests.acquire(blocking=False):
            return self._fail(handler, 429, "busy")
        try:
            self._forward(handler)
        finally:
            self._requests.release()

    def _forward(self, handler):
        route = self.route
        path, _, query = handler.path.partition("?")
        suffix = path.removeprefix(f"/{ROUTE}")
        if suffix not in APIS[route.api].paths or query not in ("", "beta=true"):
            return self._fail(handler, 404, "path")
        headers = handler.headers
        if not self._authorized(headers):
            return self._fail(handler, 401, "token")
        length = headers.get("Content-Length") or ""
        if (
            "Transfer-Encoding" in headers
            or "Content-Encoding" in headers
            or not re.fullmatch(r"[0-9]{1,9}", length)
            or int(length) > _BODY_LIMIT
        ):
            return self._fail(handler, 413, "size")
        body = handler.rfile.read(int(length))
        handler.unread = False
        if len(body) != int(length):
            return self._fail(handler, 400, "body")
        try:
            body = check_request(route, body)
        except Refusal as refusal:
            return self._fail(handler, 403, str(refusal))

        send = {"Content-Type": "application/json", "Accept-Encoding": "identity"}
        if route.api == "anthropic":
            send["x-api-key"] = route.key
            send["anthropic-version"] = "2023-06-01"
        else:
            send["Authorization"] = f"Bearer {route.key}"
        for name in ("anthropic-version", "anthropic-beta", "openai-beta"):
            value = headers.get(name)
            if value and re.fullmatch(r"[A-Za-z0-9=_.,-]{1,512}", value):
                send[name] = value
        url = urlsplit(route.base_url)
        if url.scheme == "https":
            upstream = http.client.HTTPSConnection(
                url.hostname,
                url.port,
                timeout=600,
                context=ssl.create_default_context(),
            )
        else:
            upstream = http.client.HTTPConnection(url.hostname, url.port, timeout=600)
        started = False
        try:
            target = url.path.rstrip("/") + suffix + (f"?{query}" if query else "")
            upstream.request("POST", target, body, send)
            reply = upstream.getresponse()
            if 300 <= reply.status < 400:
                return self._fail(handler, 502, "redirect")
            if reply.status in (401, 403):
                # Providers may quote part of the key in authentication errors.
                return self._fail(handler, reply.status, "upstream-auth")
            handler.send_response_only(reply.status)
            for name, value in reply.getheaders():
                lower = name.lower()
                if (
                    lower in ("content-type", "retry-after", "x-request-id")
                    or lower.startswith(("x-ratelimit-", "anthropic-ratelimit-"))
                ) and route.key not in value:
                    handler.send_header(name, value)
            handler.send_header("Connection", "close")
            handler.end_headers()
            started = True
            self._count()
            scrubber, total = _Scrubber(route.key.encode()), 0
            while chunk := reply.read1(65536):
                total += len(chunk)
                if total > _REPLY_LIMIT:
                    return self._count("reply-size")
                handler.wfile.write(scrubber.feed(chunk))
            handler.wfile.write(scrubber.held)
        except Refusal as refusal:
            self._count(str(refusal))
        except (OSError, http.client.HTTPException, ValueError):
            if started:
                with self._lock:
                    self.stats["cut"] += 1
            else:
                self._fail(handler, 502, "upstream")
        finally:
            upstream.close()


def client_hello_sni(data):
    """Return the one server name of a TLS ClientHello, or None if incomplete.

    Anything that could hide a second destination raises ValueError.
    """
    handshake, offset = b"", 0
    while True:
        if len(data) - offset < 5:
            return None
        length = int.from_bytes(data[offset + 3 : offset + 5], "big")
        if data[offset] != 22 or data[offset + 1] != 3 or not 0 < length <= 16384:
            raise ValueError("not a TLS handshake")
        if len(data) - offset - 5 < length:
            return None
        handshake += data[offset + 5 : offset + 5 + length]
        offset += 5 + length
        if len(handshake) >= 4:
            size = int.from_bytes(handshake[1:4], "big")
            if handshake[0] != 1 or size > 65536 or len(handshake) > 4 + size:
                raise ValueError("not a single ClientHello")
            if len(handshake) == 4 + size:
                break

    position = 4 + 2 + 32

    def take(count):
        nonlocal position
        piece = handshake[position : position + count]
        if len(piece) != count:
            raise ValueError("truncated ClientHello")
        position += count
        return piece

    def vector(width):
        return take(int.from_bytes(take(width), "big"))

    vector(1)  # session id
    vector(2)  # cipher suites
    vector(1)  # compression methods
    extensions = vector(2)
    if position != len(handshake):
        raise ValueError("trailing data")
    names, index = [], 0
    while index < len(extensions):
        kind = int.from_bytes(extensions[index : index + 2], "big")
        size = int.from_bytes(extensions[index + 2 : index + 4], "big")
        value = extensions[index + 4 : index + 4 + size]
        if len(value) != size:
            raise ValueError("truncated extension")
        index += 4 + size
        if kind in (0xFE0D, 0xFFCE):  # encrypted ClientHello or SNI
            raise ValueError("encrypted server name")
        if kind == 0:
            names.append(value)
    if len(names) != 1:
        raise ValueError("server name count")
    entry = names[0]
    length = int.from_bytes(entry[3:5], "big")
    if (
        len(entry) != 5 + length
        or int.from_bytes(entry[:2], "big") != 3 + length
        or entry[2] != 0
    ):
        raise ValueError("server name list")
    return entry[5:].decode("ascii").lower()


def public_addresses(host):
    """Resolve outside the sandbox and drop every non-public address."""
    found = []
    for family, _, _, _, address in socket.getaddrinfo(
        host, 443, type=socket.SOCK_STREAM
    ):
        ip = ipaddress.ip_address(address[0].partition("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_global and not ip.is_multicast:
            found.append((family, address))
    return found


class EgressProxy(_Server):
    """HTTPS CONNECT to approved host names only, port 443 only.

    ``decide(host)`` is asked about any other valid host name. It may block while
    the user answers and must bound that wait itself. Only True opens that one
    tunnel; ``approve`` keeps a host open.
    """

    def __init__(self, path, hosts=(), *, resolve=public_addresses, decide=None):
        self.hosts, self.events, self._resolve = set(), [], resolve
        self._decide, self._closed = decide, False
        for host in hosts:
            self.approve(host)
        super().__init__(path, _TUNNELS_AT_ONCE)

    def close(self):
        self._closed = True
        super().close()

    def _permitted(self, host, port):
        if port != "443":
            return False
        if host in self.hosts:
            return True
        if self._decide is None or not _HOST.fullmatch(host):
            return False
        try:
            answer = self._decide(host)
        except Exception:
            return False
        # An answer that arrives after close must not open anything.
        return answer is True and not self._closed

    def approve(self, host):
        if not isinstance(host, str) or not _HOST.fullmatch(host):
            raise ValueError("A host name such as pypi.org is required.")
        self.hosts.add(host)

    def _note(self, host, outcome):
        with self._lock:
            if len(self.events) < 200:
                name = host if _HOST.fullmatch(host) else "invalid"
                self.events.append((name, outcome))

    def handle(self, client, held):
        if not held:
            return
        client.settimeout(30)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(4096)
            if not chunk or len(data) > 8192:
                return
            data += chunk
        head, _, early = data.partition(b"\r\n\r\n")
        words = head.split(b"\r\n")[0].decode("latin-1").split(" ")
        if len(words) != 3 or words[0] != "CONNECT":
            client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            return
        host, _, port = words[1].rpartition(":")
        host = host.lower()
        if not self._permitted(host, port):
            self._note(host, "denied")
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        upstream = None
        for family, address in self._resolve(host):
            candidate = socket.socket(family, socket.SOCK_STREAM)
            candidate.settimeout(30)
            try:
                candidate.connect(address)
            except OSError:
                candidate.close()
                continue
            upstream = candidate
            break
        if upstream is None:
            self._note(host, "unreachable")
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        try:
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            hello = early
            # The tunnel must name the approved host, or a shared CDN address
            # would reach any other site it serves.
            while (name := client_hello_sni(hello) if hello else None) is None:
                chunk = client.recv(4096)
                if not chunk or len(hello) > 70000:
                    return
                hello += chunk
            if name != host:
                self._note(host, "server-name")
                return
            self._note(host, "allowed")
            upstream.sendall(hello)
            client.settimeout(None)
            upstream.settimeout(None)
            pipe_sockets(client, upstream)
        except ValueError:
            self._note(host, "server-name")
        finally:
            upstream.close()
