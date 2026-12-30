"""Coordinator-side network for sandboxed Factory agents.

An agent has no network. The only ways out are Unix sockets served here, outside
the sandbox:

* ``ModelRelay``: one model of one provider. It holds the API key or Copilot
  sign-in token, rebuilds every request, refuses provider features that would
  reach other hosts and enforces the spending budgets.
* ``EgressProxy``: HTTPS CONNECT to an explicit host list, used for the package
  registries while dependencies are prepared. Hosts can be approved later, or
  decided when an agent first asks for them.
* ``OpenProxy``: for agents with open network access. CONNECT to any port and
  plain HTTP, to public addresses and to local or private services that were
  enabled.
* ``DnsResolver``: A and AAAA answers for such an agent.
* ``McpRelay``: the user's remote MCP servers. Their addresses and keys never
  enter a sandbox.

Nothing here logs request or response content.
"""

import base64
import collections
import contextlib
import errno
import hmac
import http.client
import ipaddress
import json
import os
import re
import select
import socket
import ssl
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl, quote, unquote, urlsplit

if __package__:
    from .factory_sandbox import pipe_sockets
else:
    from factory_sandbox import pipe_sockets


ROUTE = "model"
REGISTRY_HOSTS = ("pypi.org", "files.pythonhosted.org", "registry.npmjs.org")
# An API-key route never takes these; a Copilot sign-in goes through CopilotRoute.
OAUTH_PROVIDERS = frozenset({"github-copilot", "github-copilot-enterprise"})
COPILOT = "github-copilot"
# The Copilot host also serves GitHub's remote MCP server and agent APIs, so a
# route pins the one inference path as well as the host.
_COPILOT_HOSTS = frozenset(
    f"api.{plan}githubcopilot.com"
    for plan in ("", "individual.", "business.", "enterprise.")
)
COPILOT_APIS = {
    "@opencode/ai/providers/anthropic": ("anthropic", "/v1/messages"),
    "@opencode/ai/providers/openai-compatible-responses": (
        "openai-responses",
        "/responses",
    ),
    "@opencode/ai/providers/openai-compatible": ("openai-chat", "/chat/completions"),
}
_COPILOT_APIS = COPILOT_APIS  # until the engine uses the public name
# The betas behind thinking options OpenCode sends. Others change what a request
# may carry or what it costs, so they are dropped.
_COPILOT_BETAS = frozenset(
    {
        "interleaved-thinking-2025-05-14",
        "thinking-binding-controls-2026-08-01",  # thinking.block_binding
        "thinking-display-titles-2026-12-01",  # thinking.display "titles"
    }
)
_COPILOT_VERSION = "2026-08-01"  # X-GitHub-Api-Version sent by OpenCode 2.6.x
_INTERACTIONS = frozenset(
    f"conversation-{kind}" for kind in ("agent", "subagent", "background", "compaction")
)
_AGENT_UA = re.compile(r"opencode/[A-Za-z0-9._-]{1,32}/[0-9.]{1,32}/[a-z-]{1,16}")
_INTERACTION_ID = re.compile(r"ses_[A-Za-z0-9]{1,64}")
_LOCAL_HOSTS = frozenset(
    {"127.0.0.1", "::1", "localhost", "host.containers.internal", "169.254.1.2"}
)
_PROVIDER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}")
_KEY = re.compile(r"[!-~]{1,4096}")
_HOST = re.compile(r"(?=.{1,253}\Z)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+")

# Spending ceilings per agent and per run. Providers bill by use, so they are
# deliberately low; the coordinator can set others.
AGENT_REQUESTS, AGENT_TOKENS = 100, 3_000_000
RUN_REQUESTS, RUN_TOKENS = 300, 8_000_000
UNLIMITED = 10**15  # a ceiling no run reaches, still exact in JSON
_OUTPUT_FIELDS = ("max_tokens", "max_completion_tokens", "max_output_tokens")

# Request parsing memory is bounded: by size, by the number of JSON values a body
# can hold, and by how many are parsed at once in this process.
_BODY_LIMIT = 8 * 1024 * 1024
_VALUE_LIMIT = 400_000
_PARSING = threading.BoundedSemaphore(2)
_METER_LIMIT = 4 * 1024 * 1024
_REPLY_LIMIT = 64 * 1024 * 1024
_REQUESTS_AT_ONCE = 4
# Requests held until the budget covers them, and for how long. OpenCode waits
# 300 seconds for a reply to begin.
_HELD_AT_ONCE = 4
_HOLD_LIMIT = 180
_HOLD_POLL = 0.2
# OpenCode takes any 401 or 403 as a sign-in problem and retries only rate
# limits, so a refusal of ours must not look like one.
_ERROR_TYPES = {
    401: "authentication_error",
    402: "billing_error",
    403: "permission_error",
    429: "rate_limit_error",
    502: "api_error",
}
_TUNNELS_AT_ONCE = 64
# Open network access, for each agent: connections at once, the largest request
# and reply heads, and how long a head, a connection attempt and silence may take.
OPEN_CONNECTIONS = 128
_HEAD_LIMIT, _REPLY_HEAD_LIMIT = 32 * 1024, 64 * 1024
_HEAD_TIMEOUT, _CONNECT_TIMEOUT, _IDLE_TIMEOUT = 30, 30, 900
_DNS_CONNECTIONS, _DNS_QUERIES, _DNS_TIMEOUT = 32, 64, 10
_DNS_TTL = 30

REASONS = {
    "oauth": "Factory agents cannot use this sign-in yet. Choose a model with an "
    "API key, or GitHub Copilot.",
    "credential": "Factory agents need an API key for the chosen model.",
    "route": "The model endpoint must be HTTPS, or HTTP on this machine.",
    "model": "The model reference is not valid.",
    "loading": "OpenCode has not finished loading its model list. Try again.",
    "signin": "Sign in to GitHub Copilot in this workspace first.",
    "auto": "Factory agents need a specific Copilot model, not Auto.",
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


# What a key-based model's variant may set. Anything else, headers included,
# could carry a credential into the sandbox.
_VARIANT_OPTIONS = {
    "settings": _words(
        "reasoningEffort reasoningSummary include textVerbosity thinking effort"
    ),
    "body": _words("reasoning_effort reasoning thinking output_config verbosity"),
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
    variants: tuple = ()

    def __post_init__(self):
        self._check_provider()
        if (
            self.api not in APIS
            or not _PROVIDER.fullmatch(self.provider)
            or not _MODEL.fullmatch(self.model)
        ):
            raise RouteError("model")
        if not all(type(v) is int and v > 0 for v in (self.context, self.output)):
            raise RouteError("model")
        if not isinstance(self.key, str) or not _KEY.fullmatch(self.key):
            raise RouteError("credential")
        self._check_variants()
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

    def _check_provider(self):
        if self.provider in OAUTH_PROVIDERS:
            raise RouteError("oauth")

    def _check_variants(self):
        """These are copied into the agent's configuration, inside the sandbox."""
        for variant in self.variants:
            if not (
                isinstance(variant, dict)
                and isinstance(variant.get("id"), str)
                and variant.keys() <= {"id", *_VARIANT_OPTIONS}
                and all(
                    isinstance(variant.get(part, {}), dict)
                    and variant.get(part, {}).keys() <= allowed
                    for part, allowed in _VARIANT_OPTIONS.items()
                )
            ):
                raise RouteError("model")
        if self.variants and self.key in json.dumps(self.variants, default=str):
            raise RouteError("credential")

    @property
    def ident(self):
        """The model's name in OpenCode; ``model`` is what the provider is sent."""
        return self.model

    def target(self, suffix, query):
        """The upstream request path, or None when this route does not serve it."""
        if suffix not in APIS[self.api].paths or query not in ("", "beta=true"):
            return None
        path = urlsplit(self.base_url).path.rstrip("/") + suffix
        return path + (f"?{query}" if query else "")

    def check(self, body):
        return check_request(self, body)

    def headers(self, agent, body):
        """Headers for the provider, built here; ``agent`` supplies only options."""
        send = {"Content-Type": "application/json", "Accept-Encoding": "identity"}
        if self.api == "anthropic":
            send["x-api-key"] = self.key
            send["anthropic-version"] = "2023-06-01"
        else:
            send["Authorization"] = f"Bearer {self.key}"
        for name in ("anthropic-version", "anthropic-beta", "openai-beta"):
            value = agent.get(name)
            if value and re.fullmatch(r"[A-Za-z0-9=_.,-]{1,512}", value):
                send[name] = value
        return send


# ---- GitHub Copilot -----------------------------------------------------------
def copilot_origin(url, enterprise=""):
    """Return ``https://host`` of the Copilot API, refusing every other place.

    ``api.github.com``, ``github.com`` and an enterprise's own API host never pass.
    """
    try:
        parts = urlsplit(url)
        port = parts.port
    except (ValueError, TypeError, AttributeError):
        raise RouteError("route") from None
    host = parts.hostname or ""
    allowed = set(_COPILOT_HOSTS)
    if enterprise:
        if not _HOST.fullmatch(enterprise) or enterprise == "github.com":
            raise RouteError("route")
        allowed = {f"copilot-api.{enterprise}"}
    if (
        parts.scheme != "https"
        or host not in allowed
        or port not in (None, 443)
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        raise RouteError("route")
    return f"https://{host}"


def _enterprise(metadata):
    value = metadata.get("enterpriseUrl")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise RouteError("route")
    return re.sub(r"^https?://", "", value).rstrip("/").lower()


def copilot_credential(entries):
    """Pick the active Copilot sign-in from a native ``GET /api/credential`` list.

    Returns the token and its metadata. Neither may be stored or logged.
    """
    if not isinstance(entries, list):
        raise RouteError("signin")
    found = [
        entry["value"]
        for entry in entries
        if isinstance(entry, dict)
        and entry.get("integrationID") == COPILOT
        and entry.get("active") is True
        and isinstance(entry.get("value"), dict)
    ]
    if len(found) != 1 or found[0].get("type") not in ("oauth", "key"):
        raise RouteError("signin")
    value = found[0]
    # OpenCode itself sends the OAuth record's ``refresh`` value as the bearer.
    token = value.get("refresh" if value["type"] == "oauth" else "key")
    metadata = value.get("metadata") or {}
    if not isinstance(token, str) or not isinstance(metadata, dict):
        raise RouteError("signin")
    return token, metadata


def is_local(route):
    """Whether ``route`` stays on this computer, as far as its address says."""
    return (
        not isinstance(route, CopilotRoute)
        and urlsplit(route.base_url).hostname in _LOCAL_HOSTS
    )


@dataclass(frozen=True)
class CopilotRoute(ModelRoute):
    """One Copilot model, paid for by the user's sign-in token."""

    name: str = ""  # OpenCode model ID, when it differs from the API model ID
    enterprise: str = ""
    input: int = 0
    capabilities: dict = field(default_factory=dict)

    def __post_init__(self):
        super().__post_init__()
        if copilot_origin(self.base_url, self.enterprise) != self.base_url:
            raise RouteError("route")
        if (
            not (self.name == "" or _MODEL.fullmatch(self.name))
            or type(self.input) is not int
            or self.input < 0
            or not isinstance(self.capabilities, dict)
            or not all(isinstance(variant, dict) for variant in self.variants)
        ):
            raise RouteError("model")
        # These are copied into the agent's configuration, inside the sandbox.
        copied = [self.name, self.model, self.capabilities, self.variants]
        if self.key in json.dumps(copied, default=str):
            raise RouteError("credential")

    def _check_provider(self):
        if self.provider != COPILOT:
            raise RouteError("model")
        if self.ident == "auto":
            raise RouteError("auto")

    def _check_variants(self):
        pass  # OpenCode's own for Copilot; checked with the rest in __post_init__

    @property
    def ident(self):
        return self.name or self.model

    @property
    def package(self):
        return next(name for name, (api, _) in COPILOT_APIS.items() if api == self.api)

    @classmethod
    def from_native(cls, ident, models, credentials):
        """Build from the workspace server's ``/api/model`` and ``/api/credential``."""
        token, metadata = copilot_credential(credentials)
        try:
            entry = next(
                (
                    item
                    for item in models
                    if item.get("providerID") == COPILOT and item.get("id") == ident
                ),
                None,
            )
            if entry is None or entry.get("package") not in COPILOT_APIS:
                raise RouteError("model")
            enterprise = _enterprise(metadata)
            # The catalog's URL follows the account's plan and ends in /v1 for Messages.
            url = entry.get("settings", {}).get("baseURL", "").removesuffix("/v1")
            limit = entry.get("limit", {})
            return cls(
                COPILOT,
                entry.get("modelID") or ident,
                COPILOT_APIS[entry["package"]][0],
                copilot_origin(url, enterprise),
                token,
                context=limit.get("context", 128000),
                output=limit.get("output", 16000),
                name=ident,
                enterprise=enterprise,
                input=limit.get("input", 0),
                capabilities=entry.get("capabilities") or {},
                variants=tuple(entry.get("variants") or ()),
            )
        except (AttributeError, KeyError, TypeError):
            raise RouteError("model") from None

    def target(self, suffix, query):
        path = next(path for api, path in COPILOT_APIS.values() if api == self.api)
        return path if suffix == path and not query else None

    def check(self, body):
        canonical = check_request(self, body)
        request = json.loads(canonical)
        # Paid priority tiers and server-side storage.
        _require(request.keys().isdisjoint({"service_tier", "speed"}), "field")
        # The original body: the canonical one may have had store replaced.
        _require(json.loads(body).get("store") in (None, False), "field")
        return canonical

    def headers(self, agent, body):
        request = json.loads(body)
        kind = agent.get("x-interaction-type")
        kind = kind if kind in _INTERACTIONS else "conversation-agent"
        items = request.get("input")
        items = items if isinstance(items, list) else request.get("messages")
        items = items if isinstance(items, list) else []
        follow_up, vision = _copilot_shape(self.api, items)
        client = agent.get("user-agent") or ""
        send = {
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
            "Authorization": f"Bearer {self.key}",
            "User-Agent": client if _AGENT_UA.fullmatch(client) else "opencode",
            "Openai-Intent": "conversation-edits",
            "X-GitHub-Api-Version": _COPILOT_VERSION,
            "X-Interaction-Type": kind,
            # Same rule as OpenCode, so the agent is billed like a normal session.
            "x-initiator": "agent"
            if follow_up or kind != "conversation-agent"
            else "user",
        }
        session = agent.get("x-interaction-id") or ""
        if _INTERACTION_ID.fullmatch(session):
            send["X-Interaction-Id"] = session
        if vision:
            send["Copilot-Vision-Request"] = "true"
        if self.api == "anthropic":
            send["anthropic-version"] = "2023-06-01"
            offered = (agent.get("anthropic-beta") or "").split(",")
            betas = [b.strip() for b in offered if b.strip() in _COPILOT_BETAS]
            if betas:
                send["anthropic-beta"] = ",".join(betas)
        return send


def _copilot_shape(api, items):
    """(tool follow-up, has an image), matching OpenCode's Copilot plugin."""

    def parts(value):
        value = value if isinstance(value, list) else []
        return [part for part in value if isinstance(part, dict)]

    items = parts(items)
    last = items[-1] if items else {}
    if api == "openai-responses":
        return last.get("role") != "user", any(
            part.get("type") == "input_image"
            for item in items
            for part in parts(item.get("content")) + parts(item.get("output"))
        )
    content = [part for item in items for part in parts(item.get("content"))]
    if api == "openai-chat":
        previous = items[-2] if len(items) > 1 else {}
        return (
            last.get("role") != "user" or previous.get("role") == "tool",
            any(part.get("type") == "image_url" for part in content),
        )
    content += [p for part in content for p in parts(part.get("content"))]
    return (
        last.get("role") != "user"
        or all(p.get("type") == "tool_result" for p in parts(last.get("content"))),
        any(part.get("type") == "image" for part in content),
    )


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
        # A bare {"id": ...} is a reference to something the provider stored.
        _require("type" in item or "role" in item)
        kind = item.get("type", "message")
        if kind == "message":
            _require(isinstance(item.get("role"), str))
            _check_response_parts(item.get("content"))
        elif kind in ("function_call_output", "custom_tool_call_output"):
            _check_response_parts(item.get("output"))
        else:
            # Not item_reference: a stored item is billed but not in the request.
            _require(kind in ("function_call", "custom_tool_call", "reasoning"))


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
    # Every value needs a separator or a bracket, so this bounds what parsing builds.
    if body.count(b",") + body.count(b"[") + body.count(b"{") > _VALUE_LIMIT:
        raise Refusal("body")
    try:
        request = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
        _require(isinstance(request, dict), "body")
        _require(request.keys() <= api.fields, "field")
        _require(request.get("model") == route.model, "model")
        # One paid completion per request, at the standard price tier.
        _require(request.get("n") in (None, 1), "field")
        _require(
            request.get("service_tier") in (None, "auto", "default", "standard_only"),
            "field",
        )
        _require(request.get("speed") in (None, "standard"), "field")
        tools = request.get("tools")
        if tools is not None:
            for tool in _objects(tools):
                _require(tool.get("type") in api.tool_types, "tool")
        _CHECKS[route.api](request)
        if route.api == "openai-responses":
            # Omitting it may mean true at the provider.
            request["store"] = False
        if route.api == "openai-chat" and request.get("stream"):
            # Without this a chat stream reports no token usage.
            options = request.get("stream_options")
            request["stream_options"] = {
                **(options if isinstance(options, dict) else {}),
                "include_usage": True,
            }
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


# ---- spending -----------------------------------------------------------------
_SPENDING = threading.Condition()  # notified when a reservation is settled
_RUN_BUDGETS = {}


class Budget:
    """Model requests and tokens that one agent, or all agents of a run, may use.

    ``exhausted`` becomes "requests" or "tokens" once a refusal shows that the
    budget cannot cover another ordinary request. A request that is only refused
    for asking too much leaves it unset.
    """

    def __init__(self, requests=AGENT_REQUESTS, tokens=AGENT_TOKENS):
        if not all(type(value) is int and value >= 0 for value in (requests, tokens)):
            raise ValueError("A budget needs whole numbers of requests and tokens.")
        self.requests, self.tokens = requests, tokens
        self.used_requests = self.used_tokens = self.reserved = 0
        self.exhausted = None

    def limit(self, requests, tokens, factor):
        """Set the ceilings to ``factor`` times these; "off" removes them."""
        with _SPENDING:
            if factor == "off":
                self.requests = self.tokens = UNLIMITED
            else:
                self.requests, self.tokens = requests * factor, tokens * factor

    def snapshot(self):
        with _SPENDING:
            return {
                "requests": self.requests,
                "used_requests": self.used_requests,
                "tokens": self.tokens,
                "used_tokens": self.used_tokens,
                "exhausted": self.exhausted,
            }


def run_budget(run):
    """The default budget shared by every agent of ``run`` in this process."""
    with _SPENDING:
        if run not in _RUN_BUDGETS:
            _RUN_BUDGETS[run] = Budget(RUN_REQUESTS, RUN_TOKENS)
        return _RUN_BUDGETS[run]


def _admit(budgets, cost, worst, usual):
    """Count one request against the agent's and the run's budget, or neither.

    ``cost`` bounds what this request may use, ``worst`` what any request to this
    model may use, and ``usual`` is this one without what it asks for beyond the
    model's limits. Requests run in parallel only while the budget covers each
    of them at its worst, so parallel requests cannot overshoot it together.
    Returns the function that replaces the hold with the real cost.
    """
    with _SPENDING:
        for scope, budget in zip(("", "run-"), budgets):
            spent = True
            if budget.used_requests >= budget.requests:
                kind = "requests"
            elif budget.used_tokens + cost > budget.tokens:
                kind = "tokens"
                spent = budget.used_tokens + usual > budget.tokens
            elif budget.reserved and (
                budget.used_tokens + budget.reserved + worst > budget.tokens
            ):
                raise Refusal(f"{scope}budget-wait")  # retry when one has settled
            else:
                continue
            refusal = Refusal(f"{scope}budget-{kind}")
            if spent:
                budget.exhausted = kind
                refusal.spent = scope + kind
            raise refusal
        for budget in budgets:
            budget.used_requests += 1
            budget.reserved += worst

    def settle(tokens):
        with _SPENDING:
            for budget in budgets:
                budget.reserved -= worst
                budget.used_tokens += tokens
            _SPENDING.notify_all()

    return settle


def _reservation(route, path, body):
    """The ``cost``, ``worst`` and ``usual`` tokens of one request; see ``_admit``."""
    if path.endswith("/count_tokens"):
        return 0, 0, 0
    request = json.loads(body)
    # Never below the model's own limit, whatever the request names.
    output = max(
        [route.output]
        + [request[name] for name in _OUTPUT_FIELDS if type(request.get(name)) is int]
    )
    # Two bytes a token is well below what text and code average.
    cost = len(body) // 2 + output
    usual = min(len(body) // 2, route.context) + route.output
    return cost, max(cost, route.context + route.output), usual


class _Meter:
    """Read the token counts a provider reports in a stream or one JSON reply.

    ``ended`` is set only by the reply's own end marker, so a truncated stream
    cannot pass off early counts as the total.
    """

    _ENDS = ("message_stop", "response.completed", "response.incomplete")

    def __init__(self, stream):
        self.stream, self.pending = stream, bytearray()
        self.counts, self.ended = {}, False

    def feed(self, chunk):
        self.pending += chunk
        if self.stream and b"\n" in chunk:
            *lines, rest = bytes(self.pending).split(b"\n")
            self.pending = bytearray(rest)
            for line in lines:
                if line.startswith(b"data:"):
                    self._read(line[5:].strip())
        if len(self.pending) > _METER_LIMIT:
            self.pending.clear()

    def close(self):
        """The reply arrived in full as far as HTTP can tell."""
        if not self.stream and self._read(bytes(self.pending)):
            self.ended = True

    def _read(self, data):
        if data == b"[DONE]":
            self.ended = True
            return False
        if self.stream and not any(
            marker in data for marker in (b'"usage"', b"message_stop", b'"response.')
        ):
            return False
        try:
            value = json.loads(data)
        except (ValueError, RecursionError):
            return False
        if not isinstance(value, dict):
            return False
        # Chat and JSON replies, Anthropic message_start, Responses events.
        for holder in (value, value.get("message"), value.get("response")):
            usage = holder.get("usage") if isinstance(holder, dict) else None
            if not isinstance(usage, dict):
                continue
            for name, count in usage.items():
                if type(count) is int and 0 < count < 10**9:
                    # Repeated reports are cumulative, so keep the largest.
                    self.counts[name] = max(count, self.counts.get(name, 0))
        if value.get("type") in self._ENDS:
            self.ended = True
        return True

    def tokens(self):
        """All tokens reported for this reply, or None if none were."""
        count = self.counts.get
        parts = sum(
            count(name, 0)
            for name in (
                "prompt_tokens",
                "input_tokens",
                "cache_creation_input_tokens",
                "cache_read_input_tokens",
                "completion_tokens",
                "output_tokens",
            )
        )
        return max(parts, count("total_tokens", 0)) or None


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


def _port(url):
    # Always given: http.client would read the last group of "::1" as the port.
    if url.port is not None:
        return url.port
    return 443 if url.scheme == "https" else 80


def _connect(url):
    if url.scheme == "https":
        return http.client.HTTPSConnection(
            url.hostname, _port(url), timeout=600, context=ssl.create_default_context()
        )
    return http.client.HTTPConnection(url.hostname, _port(url), timeout=600)


def _gone(connection):
    """True once the other end has hung up, also with bytes of it still unread."""
    try:
        poller = select.poll()
        poller.register(connection, select.POLLRDHUP)  # POLLHUP needs no asking
        return bool(poller.poll(0))
    except (OSError, ValueError):
        return True


class _ModelHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 120

    def log_message(self, *args):
        pass

    def send_error(self, *args, **kwargs):
        # Read the body first, or the client sees a broken pipe instead of this.
        headers = getattr(self, "headers", None)
        if headers is not None:
            self.server._discard_body(self)
        super().send_error(*args, **kwargs)

    def do_POST(self):
        self.server.forward(self)


class ModelRelay(_Server):
    """Serve one ``ModelRoute`` to one agent, identified by its own token."""

    def __init__(self, path, route, token, *, budgets=None, connect=None):
        self.route, self._token, self._connect = route, token.encode(), connect
        # The agent's own budget, then the one its run shares.
        self.budgets = tuple(budgets) if budgets else (Budget(),)
        # "cut" counts replies ended early, for example by an interrupted session,
        # "held" requests that had to wait for the budget.
        self.stats = {"forwarded": 0, "cut": 0, "held": 0, "refused": {}}
        self._spent = ""
        self._requests = threading.BoundedSemaphore(_REQUESTS_AT_ONCE)
        self._held = threading.BoundedSemaphore(_HELD_AT_ONCE)
        self._closed = False
        # A few connections more than that, so the excess is told to retry.
        super().__init__(path, _REQUESTS_AT_ONCE + _HELD_AT_ONCE + 4)

    def close(self):
        with _SPENDING:
            self._closed = True
            _SPENDING.notify_all()
        super().close()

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

    def take_spent(self):
        """The limit that refused this agent since the last call, or "".

        "requests" or "tokens" is the agent's own, "run-..." the run's. Another
        agent spending the run's budget leaves it empty here.
        """
        with self._lock:
            spent, self._spent = self._spent, ""
        return spent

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
        # The message must not read as a spent quota when the status is 429.
        message = f"oc-box relay refused the request: {code}"
        if code.endswith("budget-wait"):
            message = f"Waiting for other requests within the spending limit ({code})."
        elif "budget-tokens" in code:
            message = f"The Factory spending limit cannot cover this request ({code})."
        elif "budget-" in code:
            message = f"The Factory spending limit is used up ({code})."
        # Both shapes, so either kind of client shows the message.
        body = json.dumps(
            {
                "type": "error",
                "error": {
                    "type": _ERROR_TYPES.get(status, "invalid_request_error"),
                    "message": message,
                },
            }
        ).encode()
        handler.send_response_only(status)
        if status == 429:
            handler.send_header("Retry-After", "2")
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
        handler.active = True  # holds one of the request slots
        try:
            self._forward(handler)
        finally:
            if handler.active:
                self._requests.release()

    def _admit_when_free(self, handler, cost, worst, usual):
        """Admit a request, holding it while it only has to wait for others.

        OpenCode sends some requests side by side, and the budget may cover only
        one of them at its worst. A held request keeps no request or parsing slot.
        Returns None once nobody is waiting for the answer any more.
        """
        try:
            return _admit(self.budgets, cost, worst, usual)
        except Refusal as refusal:
            if not str(refusal).endswith("budget-wait"):
                raise
            if not self._held.acquire(blocking=False):
                raise
        self._requests.release()
        handler.active = False
        try:
            with self._lock:
                self.stats["held"] += 1
            deadline = time.monotonic() + _HOLD_LIMIT
            with _SPENDING:  # released while waiting
                while not (self._closed or _gone(handler.connection)):
                    expired = time.monotonic() >= deadline
                    if self._requests.acquire(blocking=False):
                        try:
                            settle = _admit(self.budgets, cost, worst, usual)
                        except Refusal as refusal:
                            self._requests.release()
                            if expired or not str(refusal).endswith("budget-wait"):
                                raise
                        else:
                            handler.active = True
                            return settle
                    elif expired:
                        raise Refusal("busy")
                    _SPENDING.wait(_HOLD_POLL)
            return None
        finally:
            self._held.release()

    def _forward(self, handler):
        route = self.route
        path, _, query = handler.path.partition("?")
        suffix = path.removeprefix(f"/{ROUTE}")
        target = route.target(suffix, query)
        if target is None:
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
            with _PARSING:
                body = route.check(body)
                send = route.headers(handler.headers, body)
                cost, worst, usual = _reservation(route, suffix, body)
            settle = self._admit_when_free(handler, cost, worst, usual)
        except Refusal as refusal:
            code = str(refusal)
            if spent := getattr(refusal, "spent", None):
                with self._lock:
                    self._spent = spent
            if code == "busy" or code.endswith("-wait"):
                return self._fail(handler, 429, code)
            return self._fail(handler, 402 if "budget-" in code else 400, code)
        if settle:
            self._relay_reply(handler, target, body, send, cost, settle)

    def _relay_reply(self, handler, target, body, send, reservation, settle):
        route = self.route
        upstream = (self._connect or _connect)(urlsplit(route.base_url))
        # What the request costs unless the provider reports a complete count.
        cost, meter, started = 0, None, False
        try:
            upstream.connect()
            cost = reservation
            upstream.request("POST", target, body, send)
            reply = upstream.getresponse()
            if not 200 <= reply.status < 300:
                cost = 0
            if 300 <= reply.status < 400:
                return self._fail(handler, 502, "redirect")
            if reply.status in (401, 403):
                # Providers may quote part of the key in authentication errors.
                return self._fail(handler, reply.status, "upstream-auth")
            stream = "event-stream" in (reply.getheader("Content-Type") or "")
            meter = _Meter(stream)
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
                meter.feed(chunk)  # first, so a reply cut here is still counted
                total += len(chunk)
                if total > _REPLY_LIMIT:
                    return self._count("reply-size")
                handler.wfile.write(scrubber.feed(chunk))
            meter.close()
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
            if cost and meter:
                reported = meter.tokens()
                if meter.ended and reported is not None:
                    cost = reported
                else:  # cut short or unreported: never charge less than reserved
                    cost = max(cost, reported or 0)
            settle(cost)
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


# ---- public destinations -------------------------------------------------------
_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# What is not a public destination, listed here so that an older Python's tables
# make no difference. IPv6 outside global unicast is refused anyway.
_NOT_PUBLIC = tuple(
    map(
        ipaddress.ip_network,
        """0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
        172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16
        198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
        168.63.129.16/32
        2001::/23 2001:db8::/32 2002::/16 3fff::/20""".split(),
    )
)
# This network namespace's routes. A prefix shorter than these is a default
# route, whole or split in parts as VPNs add it, not a local network.
_ROUTES = {4: "/proc/net/route", 6: "/proc/net/ipv6_route"}
_LOCAL_PREFIX = {4: 8, 6: 16}
# Where this namespace's own addresses are listed, beside its routes.
_ADDRESSES = {4: "/proc/net/fib_trie", 6: "/proc/net/if_inet6"}
# The most networks a report of the host may hold, and how long it holds.
_HOST_LIMIT, HOST_LIFETIME = 4096, 30


def _assigned_here(ip):
    """This machine's own address reaches services that listen on every one."""
    family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.bind((str(ip), 0))
    except OSError as error:
        return error.errno != errno.EADDRNOTAVAIL
    return True


def _local_networks(version):
    """The networks reached directly, and the gateways; raises when unreadable."""
    found = []
    with open(_ROUTES[version]) as table:
        for line in table:
            fields = line.split()
            if version == 4:
                if fields[0] == "Iface":
                    continue
                # Addresses are printed as the kernel holds them in memory.
                destination, gateway, mask = (
                    int(fields[at], 16).to_bytes(4, sys.byteorder) for at in (1, 2, 7)
                )
                length = bin(int.from_bytes(mask, "big")).count("1")
            else:
                destination, gateway = map(bytes.fromhex, (fields[0], fields[4]))
                length = int(fields[1], 16)
            if any(gateway):
                found.append(ipaddress.ip_network(gateway))
            elif length >= _LOCAL_PREFIX[version]:
                found.append(ipaddress.ip_network((destination, length), strict=False))
    return found


def _on_local_network(ip):
    """True for a neighbour or a gateway, and whenever the routes are unknown."""
    try:
        return any(ip in network for network in _local_networks(ip.version))
    except (OSError, ValueError, IndexError):
        return True


def _inner(ip):
    """The IPv4 address a mapped or NAT64 one stands for, else ``ip``."""
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in _NAT64:
            return ipaddress.ip_address(ip.packed[-4:])
    return ip


def public_address(address):
    """True only for another machine's address on the public Internet.

    Neighbours and gateways do not count, whatever their addresses.
    """
    try:
        ip = _inner(ipaddress.ip_address(address))
    except ValueError:
        return False
    if ip.version == 6 and ip not in _GLOBAL_UNICAST:
        return False
    return (
        not any(ip in network for network in _NOT_PUBLIC)
        and not _assigned_here(ip)
        and not _on_local_network(ip)
    )


def _own_networks(version):
    """This namespace's addresses and their networks. Raises when unreadable, or
    empty: loopback is always there."""
    found, address = [], None
    with open(_ADDRESSES[version]) as table:
        for line in table:
            words = line.split()
            if version == 6:
                address, length = bytes.fromhex(words[0]), int(words[2], 16)
                found.append(ipaddress.ip_network(address))
                if length >= _LOCAL_PREFIX[6]:
                    network = ipaddress.ip_network((address, length), strict=False)
                    found.append(network)
            elif words[:1] == ["|--"]:
                address = words[1]
            elif words[1:] in (["host", "LOCAL"], ["link", "UNICAST"]):
                length = int(words[0].lstrip("/"))
                if length >= _LOCAL_PREFIX[4]:
                    network = f"{address}/{length}"
                    found.append(ipaddress.ip_network(network, strict=False))
    if not found:
        raise ValueError("no addresses")
    return found


def host_networks():
    """The host's addresses, attached networks and gateways, for its engine.

    The coordinator reads this on the host, whose other interfaces the container
    does not see. A family that cannot be read is refused whole. The result is
    never logged or saved.
    """
    report = []
    for version, everything in ((4, "0.0.0.0/0"), (6, "::/0")):
        try:
            found = _local_networks(version) + _own_networks(version)
            found = [str(net) for net in ipaddress.collapse_addresses(found)]
        except (OSError, ValueError, IndexError):
            found = [everything]
        report += found if len(found) <= _HOST_LIMIT // 2 else [everything]
    return report


class HostNetworks:
    """The engine's copy of ``host_networks``. Nothing is public without a
    current, well formed report."""

    def __init__(self, lifetime=HOST_LIFETIME):
        self._lifetime, self._report = lifetime, None  # (networks, until)

    def update(self, report):
        try:
            if not (
                isinstance(report, list)
                and 0 < len(report) <= _HOST_LIMIT
                and all(isinstance(network, str) for network in report)
            ):
                raise ValueError("report")
            networks = tuple(map(ipaddress.ip_network, report))
        except ValueError:
            self._report = None
        else:
            self._report = networks, time.monotonic() + self._lifetime

    def public(self, address):
        """``public_address``, and neither the host's nor attached to it."""
        report = self._report
        if report is None or time.monotonic() >= report[1]:
            return False
        if not public_address(address):
            return False
        ip = ipaddress.ip_address(address)
        return not any(
            judged in network for judged in {ip, _inner(ip)} for network in report[0]
        )


def resolve_addresses(host, port):
    """``(family, socket address)`` pairs, looked up outside the sandbox."""
    return [
        (family, address)
        for family, _, _, _, address in socket.getaddrinfo(
            host, port, type=socket.SOCK_STREAM
        )
    ]


def public_addresses(host, public=public_address):
    """Resolve outside the sandbox and drop every non-public address."""
    return [
        (family, address)
        for family, address in resolve_addresses(host, 443)
        if public(address[0])
    ]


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


# ---- open network access ---------------------------------------------------------
_TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}")
_HOST_NAME = re.compile(
    r"(?=.{1,253}\Z)[a-z0-9_][a-z0-9_-]{0,62}(?:\.[a-z0-9_][a-z0-9_-]{0,62})*"
)
# Headers that are about the agent's connection to the proxy. ``Host`` is
# rebuilt from the address asked for, and ``Upgrade`` is not carried.
_REQUEST_HOP = frozenset(
    (
        b"connection proxy-connection keep-alive proxy-authorization "
        b"proxy-authenticate te upgrade host"
    ).split()
)
_REPLY_HOP = frozenset(
    b"connection proxy-connection keep-alive proxy-authenticate".split()
)
_REFUSALS = {
    "invalid": ("400 Bad Request", "this proxy request was not understood"),
    "denied": (
        "403 Forbidden",
        (
            "no public destination of that name; local and private services are "
            "reachable only once enabled"
        ),
    ),
    "unreachable": ("502 Bad Gateway", "the destination could not be reached"),
    "busy": ("503 Service Unavailable", "too many connections are open"),
}


def _host_name(text):
    """The one spelling of a destination host, or None."""
    if not isinstance(text, str):
        return None
    text = text.lower().removesuffix(".")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return text if _HOST_NAME.fullmatch(text) else None
    return None if "%" in text else ip.compressed


def _authority(text, default=None):
    """``(host, port)`` from ``host:port``, or ValueError."""
    bracketed = text.startswith("[")
    if bracketed:
        host, bracket, rest = text[1:].partition("]")
        if not bracket or (rest and not rest.startswith(":")):
            raise ValueError("address")
        port = rest[1:]
    else:
        host, _, port = text.partition(":")
    name = _host_name(host)
    if name is None or bracketed != (":" in name):
        raise ValueError("host")
    if not port and default:
        return name, default
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) < 65536:
        raise ValueError("port")
    return name, int(port)


class Services:
    """The exact local or private hosts and ports that open agents may reach.

    One object can be shared by several agents and extended while they run.
    """

    def __init__(self, entries=()):
        self._entries = set()
        for host, port in entries:
            self.enable(host, port)

    def enable(self, host, port):
        name = _host_name(host)
        if name is None or type(port) is not int or not 0 < port < 65536:
            raise ValueError("A host name or address and a port number are required.")
        self._entries.add((name, port))

    def __contains__(self, service):
        return service in self._entries

    def __len__(self):
        return len(self._entries)


class _Stream:
    """Bounded reads from one socket that keep what arrived early."""

    def __init__(self, source):
        self.source, self.buffer = source, bytearray()

    def _fill(self):
        chunk = self.source.recv(65536)
        if not chunk:
            raise EOFError
        self.buffer += chunk

    def _take(self, count):
        piece = bytes(self.buffer[:count])
        del self.buffer[:count]
        return piece

    def until(self, marker, limit, deadline=None):
        while True:
            end = self.buffer.find(marker)
            if 0 <= end <= limit - len(marker):
                return self._take(end + len(marker))
            if end >= 0 or len(self.buffer) >= limit:
                raise ValueError("too long")
            if deadline is not None:
                self.source.settimeout(max(deadline - time.monotonic(), 0.001))
            self._fill()

    def copy(self, send, count=None):
        """Pass on exactly ``count`` bytes, or everything until the end."""
        while count is None or count:
            if not self.buffer:
                try:
                    self._fill()
                except EOFError:
                    if count is None:
                        return
                    raise
            piece = self._take(len(self.buffer) if count is None else count)
            send(piece)
            if count is not None:
                count -= len(piece)

    def copy_chunked(self, send):
        while True:
            line = self.until(b"\r\n", 1024)
            size = line[:-2].partition(b";")[0].strip(b" \t")
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,15}", size):
                raise ValueError("chunk size")
            send(line)
            if not int(size, 16):
                break
            self.copy(send, int(size, 16))
            end = bytearray()
            self.copy(end.extend, 2)
            if end != b"\r\n":
                raise ValueError("chunk end")
            send(bytes(end))
        for _ in range(100):  # trailers
            line = self.until(b"\r\n", 8192)
            send(line)
            if line == b"\r\n":
                return
        raise ValueError("trailers")


def _framing(headers):
    """``"chunked"``, a length, or None when no header says; ValueError if unclear."""
    lengths = [value for name, value in headers if name.lower() == b"content-length"]
    codings = [value for name, value in headers if name.lower() == b"transfer-encoding"]
    if codings:
        if lengths or [coding.lower() for coding in codings] != [b"chunked"]:
            raise ValueError("transfer encoding")
        return "chunked"
    if not lengths:
        return None
    if len(lengths) != 1 or not re.fullmatch(rb"[0-9]{1,15}", lengths[0]):
        raise ValueError("content length")
    return int(lengths[0])


def _request(head):
    """``(method, target, version, headers)`` of a proxy request, strictly."""
    first, *lines = head.split(b"\r\n")
    words = first.split(b" ")
    if (
        len(words) != 3
        or not _TOKEN.fullmatch(words[0])
        or not re.fullmatch(rb"[!-~]{1,16384}", words[1])
        or words[2] not in (b"HTTP/1.1", b"HTTP/1.0")
        or len(lines) > 100
    ):
        raise ValueError("request line")
    headers = []
    for line in lines:
        name, colon, value = line.partition(b":")
        if not colon or not _TOKEN.fullmatch(name) or re.search(rb"[\0\r\n]", value):
            raise ValueError("header")
        headers.append((name, value.strip(b" \t")))
    return words[0], words[1].decode("ascii"), words[2], headers


def _plain_request(method, target, version, headers):
    """``(destination, head to send, body framing)`` of one plain HTTP request."""
    if target[:7].lower() != "http://":
        raise ValueError("scheme")
    rest = target[7:]
    end = next((at for at, char in enumerate(rest) if char in "/?#"), len(rest))
    host, port = _authority(rest[:end], 80)
    path = rest[end:].partition("#")[0]
    path = path if path.startswith("/") else "/" + path
    authority = f"[{host}]" if ":" in host else host
    if port != 80:
        authority += f":{port}"
    framing = _framing(headers)
    hop = set(_REQUEST_HOP)
    for name, value in headers:
        if name.lower() == b"connection":
            hop.update(word.strip().lower() for word in value.split(b","))
    hop -= {b"content-length", b"transfer-encoding"}
    head = [
        method + f" {path} ".encode("ascii") + version,
        b"Host: " + authority.encode("ascii"),
        *(n + b": " + v for n, v in headers if n.lower() not in hop),
        b"Connection: close",
        b"\r\n",
    ]
    return (host, port), b"\r\n".join(head), framing


def _reply(method, upstream, client):
    """Pass one reply on, then end it, so that no second request follows."""
    stream, started = _Stream(upstream), False
    try:
        while True:
            head = stream.until(b"\r\n\r\n", _REPLY_HEAD_LIMIT)
            first, *lines = head[:-4].split(b"\r\n")
            status = re.match(rb"HTTP/1\.[01] ([0-9]{3})", first)
            if not status:
                raise ValueError("status line")
            code, started = int(status[1]), True
            if not 100 <= code < 200 or code == 101:
                break
            client.sendall(head)  # an interim reply, such as 100 Continue
        headers = [
            (name.strip(), value.strip())
            for name, _, value in (line.partition(b":") for line in lines)
        ]
        kept = [
            line
            for line, (name, _) in zip(lines, headers)
            if name.lower() not in _REPLY_HOP
        ]
        client.sendall(b"\r\n".join([first, *kept, b"Connection: close", b"", b""]))
        try:
            framing = _framing(headers)
        except ValueError:
            framing = None
        if method == b"HEAD" or code in (204, 304):
            return
        if framing == "chunked":
            stream.copy_chunked(client.sendall)
        else:
            stream.copy(client.sendall, framing)
    except Exception:  # the server's bytes are untrusted: nothing is printed
        if not started:
            with contextlib.suppress(OSError):
                _refuse(client, "unreachable")
    finally:
        with contextlib.suppress(OSError):
            client.shutdown(socket.SHUT_WR)


def _refuse(client, outcome):
    status, reason = _REFUSALS[outcome]
    body = f"oc-box: {reason}.\n".encode()
    client.sendall(
        f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        + body
    )


def _tunnel(first, second, idle):
    """Copy both ways until both ends are done, or neither says anything."""
    heard = [time.monotonic()]

    def copy(source, target):
        with contextlib.suppress(OSError, ValueError):
            poller = select.poll()
            poller.register(source, select.POLLIN)
            while True:
                if not poller.poll(1000 * min(idle, 5)):
                    if time.monotonic() - heard[0] >= idle:
                        break
                    continue
                if not (chunk := source.recv(65536)):
                    break
                heard[0] = time.monotonic()
                target.sendall(chunk)
                heard[0] = time.monotonic()
        with contextlib.suppress(OSError):
            target.shutdown(socket.SHUT_WR)

    other = threading.Thread(target=copy, args=(second, first), daemon=True)
    other.start()
    copy(first, second)
    other.join()


class OpenProxy(_Server):
    """The route out for one agent with open network access.

    ``CONNECT`` to any port, and plain HTTP one request to a connection, to
    public addresses. Any other destination opens only while its exact host and
    port is in ``services``. A name is looked up once for each connection and
    only an address that was judged is dialled. Only outcomes are counted: no
    host, URL or header is kept.
    """

    def __init__(
        self,
        path,
        services=None,
        *,
        resolve=resolve_addresses,
        public=public_address,
        idle=_IDLE_TIMEOUT,
    ):
        self.services = Services() if services is None else services
        self.stats = collections.Counter()
        self._resolve, self._public, self._idle = resolve, public, idle
        self._open, self._closed = set(), False
        super().__init__(path, OPEN_CONNECTIONS)

    def close(self):
        with self._lock:
            self._closed = True
            for connection in self._open:
                with contextlib.suppress(OSError):
                    connection.shutdown(socket.SHUT_RDWR)
        super().close()

    @contextlib.contextmanager
    def _tracked(self, connection):
        """Let ``close`` cut the connection for as long as it is in use."""
        with self._lock:
            if self._closed:
                raise OSError("closed")
            self._open.add(connection)
        try:
            yield connection
        finally:
            with self._lock:
                self._open.discard(connection)

    def _count(self, outcome):
        with self._lock:
            self.stats[outcome] += 1

    def _fail(self, client, outcome):
        self._count(outcome)
        _refuse(client, outcome)

    def handle(self, client, held):
        if not held:
            client.settimeout(1)
            return self._fail(client, "busy")
        with self._tracked(client):
            stream = _Stream(client)
            try:
                head = stream.until(
                    b"\r\n\r\n", _HEAD_LIMIT, time.monotonic() + _HEAD_TIMEOUT
                )
                method, target, version, headers = _request(head[:-4])
                if method == b"CONNECT":
                    destination, send = _authority(target), None
                else:
                    destination, send, framing = _plain_request(
                        method, target, version, headers
                    )
            except ValueError:
                client.settimeout(5)
                return self._fail(client, "invalid")
            client.settimeout(self._idle)
            upstream, outcome = self._dial(*destination)
            if upstream is None:
                return self._fail(client, outcome)
            with upstream, self._tracked(upstream):
                self._count(outcome)
                upstream.settimeout(self._idle)
                if send is None:
                    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    upstream.sendall(bytes(stream.buffer))
                    _tunnel(client, upstream, self._idle)
                else:
                    self._forward(stream, upstream, method, send, framing)

    def _forward(self, stream, upstream, method, send, framing):
        """Send one request with exactly its own body, and pass on its reply."""
        client = stream.source
        upstream.sendall(send)
        answering = threading.Thread(
            target=_reply, args=(method, upstream, client), daemon=True
        )
        answering.start()
        try:
            if framing == "chunked":
                stream.copy_chunked(upstream.sendall)
            elif framing:
                stream.copy(upstream.sendall, framing)
        except (EOFError, ValueError):  # the agent's body was cut short or unclear
            with contextlib.suppress(OSError):
                upstream.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # a server may answer before it has read everything
        answering.join()

    def _dial(self, host, port):
        """``(socket, "allowed")``, or ``(None, why not)``."""
        enabled = (host, port) in self.services
        try:
            found = self._resolve(host, port)
        except (OSError, UnicodeError):
            found = []
        if not enabled:
            # One answer for a private name and a missing one, so that private
            # names cannot be told apart.
            found = [item for item in found if self._public(item[1][0])]
            if not found:
                return None, "denied"
        deadline = time.monotonic() + _CONNECT_TIMEOUT
        for family, address in found[:16]:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            connection = None
            try:
                connection = socket.socket(family, socket.SOCK_STREAM)
                connection.settimeout(left)
                with self._tracked(connection):
                    connection.connect(address)
                # Judged again on what was really connected to.
                if enabled or self._public(connection.getpeername()[0]):
                    return connection, "allowed"
                connection.close()
                return None, "denied"
            except OSError:
                if connection is not None:
                    connection.close()
        return None, "unreachable"


# ---- names for agents with open network access -----------------------------------
def _lookup(name):
    return [
        item[4][0] for item in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    ]


def dns_reply(query, lookup=_lookup, public=public_address):
    """The answer to one DNS query, or None for what is not a query.

    Only the question is read. A and AAAA questions are looked up, fully
    qualified, by the system resolver; nothing else the agent sends reaches it.
    A name with no public address does not exist here.
    """
    if len(query) < 12:
        return None
    ident, flags, questions, answers, authorities, _ = struct.unpack_from("!6H", query)
    if flags & 0x8000:
        return None

    def reply(code, question=b"", records=()):
        header = struct.pack(
            "!6H",
            ident,
            0x8080 | flags & 0x0100 | code,
            bool(question),
            len(records),
            0,
            0,
        )
        return header + question + b"".join(records)

    if flags & 0x7800:
        return reply(4)  # only standard queries
    if questions != 1 or answers or authorities:
        return reply(1)
    labels, at = [], 12
    while True:
        if at >= len(query):
            return reply(1)
        size = query[at]
        at += 1
        if not size:
            break
        if size > 63 or at + size > len(query) or at + size - 12 > 254:
            return reply(1)  # also a compression pointer
        labels.append(query[at : at + size])
        at += size
    if at + 4 > len(query):
        return reply(1)
    kind, group = struct.unpack_from("!2H", query, at)
    question = query[12 : at + 4]
    if group != 1:
        return reply(5, question)
    if kind not in (1, 28):
        return reply(0, question)  # no other records, and no lookup
    if not labels or not all(re.fullmatch(rb"[A-Za-z0-9_-]+", part) for part in labels):
        return reply(3, question)
    try:
        found = lookup(b".".join(labels).decode("ascii") + ".")
    except socket.gaierror as error:
        # A name without addresses answers like a private and a missing one.
        missing = (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", None))
        return reply(3 if error.errno in missing else 2, question)
    except (OSError, UnicodeError):
        return reply(2, question)
    reachable = [ipaddress.ip_address(item) for item in found if public(item)]
    if not reachable:
        return reply(3, question)
    wanted, records, size = 4 if kind == 1 else 6, [], 12 + len(question)
    for ip in dict.fromkeys(reachable):
        if ip.version != wanted or getattr(ip, "ipv4_mapped", None):
            continue
        record = struct.pack("!3HIH", 0xC00C, kind, 1, _DNS_TTL, len(ip.packed))
        record += ip.packed
        size += len(record)
        if size > 512:  # what every client takes over UDP
            break
        records.append(record)
    return reply(0, question, records)


class DnsResolver(_Server):
    """Answer DNS queries, framed as over TCP, for one sandbox."""

    def __init__(self, path, *, lookup=_lookup, public=public_address):
        self._lookup, self._public = lookup, public
        super().__init__(path, _DNS_CONNECTIONS)

    def handle(self, client, held):
        if not held:
            return
        client.settimeout(_DNS_TIMEOUT)
        stream = _Stream(client)
        for _ in range(_DNS_QUERIES):
            size = bytearray()
            stream.copy(size.extend, 2)
            length = int.from_bytes(size, "big")
            if not 12 <= length <= 4096:
                return
            query = bytearray()
            stream.copy(query.extend, length)
            reply = dns_reply(bytes(query), self._lookup, self._public)
            if reply is None:
                return
            client.sendall(len(reply).to_bytes(2, "big") + reply)


# ---- remote MCP servers that need a key ----------------------------------------
MCP_ROUTE = "mcp"
MCP_PORT = 47815  # inside a sandbox, the loopback port that reaches McpRelay
_MCP_CONNECTIONS = 32  # as many as the sandbox's forwarder carries
_MCP_REQUEST_LIMIT = 4 * 1024 * 1024
_MCP_MESSAGE_LIMIT = 8 * 1024 * 1024  # one JSON reply, or one event of a stream
_MCP_ERROR_LIMIT = 64 * 1024
# A request body, a reply or an event of a stream above this takes one of a few
# places, so that many connections cannot each hold a large one.
_MCP_LARGE, _MCP_PLACES, _MCP_PLACE_WAIT = 64 * 1024, 4, 60
_MCP_CONNECT_TIMEOUT, _MCP_IDLE, _MCP_LIFETIME = 30, 600, 3600
_MCP_PARSING = threading.BoundedSemaphore(2)
_MCP_URL = re.compile(r"[!-\[\]-~]{1,4096}")  # visible ASCII without a backslash
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}")
_HEADER_VALUE = re.compile(r"[\t -~]{0,8192}")
_FRAMING = frozenset({"content-length", "transfer-encoding", "connection"})
# The request headers of stock OpenCode 2.6 that a server is meant to get. All
# others stay here, its Authorization (the relay token) first.
_MCP_REQUEST_HEADERS = {
    "accept": re.compile(r"[A-Za-z0-9*/.+;=, -]{1,256}"),
    "last-event-id": re.compile(r"[ -~]{1,1024}"),
    "mcp-method": re.compile(r"[A-Za-z0-9_./-]{1,128}"),
    "mcp-name": re.compile(r"[\t -~]{0,4096}"),
    "mcp-protocol-version": re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}"),
    "mcp-session-id": re.compile(r"[!-~]{1,1024}"),
}
# A tool can name arguments that are repeated in headers (MCP 2026-07-28).
_MCP_PARAM = re.compile(r"mcp-param-[!#$%&'*+.^_`|~0-9a-z-]{1,64}")
_MCP_PARAM_VALUE, _MCP_PARAMS = re.compile(r"[\t -~]{0,4096}"), 16
_MCP_REPLY_HEADERS = {
    "mcp-session-id": _MCP_REQUEST_HEADERS["mcp-session-id"],
    "mcp-protocol-version": _MCP_REQUEST_HEADERS["mcp-protocol-version"],
    "retry-after": re.compile(r"[0-9]{1,6}"),
}
_EVENT_FIELD = re.compile(rb"[ -~]{0,1024}")
# Requests that change nothing: the handshake and the listings. Only these, and a
# GET, are ever sent a second time, as a server may have made the change of a tool
# call before it answered with an error.
_MCP_REPEATABLE = frozenset(
    {"initialize", "server/discover", "ping", "prompts/list", "tools/list"}
    | {"resources/list", "resources/templates/list"}
)
_MCP_REPEATABLE_BYTES = 64 * 1024
# Error texts by which OpenCode tells that its session expired.
_SESSION_TEXTS = (
    "Bad Request: Server not initialized",
    "No valid session ID provided",
)
# Hosts to whose address OpenCode 2.6 does not add ``codemode=false``.
_KEEPS_ADDRESS = re.compile(
    r".*\.googleapis\.com|(?:.*\.)?zohomcp\.[a-z.]+|mcp\.dropbox\.com|"
    r"agenttools\.wolfram\.com|mcp\.launchdarkly\.com|localhost|::1|127(?:\.[0-9]+){3}"
)
# Which values may not come back: every query value, header values that do not
# only say what is accepted or who is asking, and parts of the path that do not
# read as words.
_NOT_KEYS = frozenset(
    {"accept", "accept-encoding", "accept-language", "content-type", "user-agent"}
)
# Address parameters that list tools: their values name what a reply must show.
_TOOL_PARAMETERS = frozenset({"tools", "toolsets"})
_WORDS = re.compile(r"[a-z]{1,15}(?:[-_.][a-z]{1,15})*")
_KEY_LENGTH = 8  # anything shorter is an ordinary word
_REMOVED = "[key removed by oc-box]"
# The escapes of JSON, for a reply that carries JSON as text.
_ESCAPE = re.compile(r"\\(u[0-9a-fA-F]{4}|.)", re.DOTALL)
_ESCAPED = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _repeatable(command, headers, body):
    """Whether the server may get this request twice. The server reads the bytes
    itself, so only what every reader takes for the same handshake or listing."""
    named = headers.get("mcp-method")  # a server may go by this instead
    if command != "POST":
        return command == "GET" and named is None
    if len(body) > _MCP_REPEATABLE_BYTES:
        return False

    def once(pairs):
        # Readers differ on which of two equal names counts, some in any case.
        if len({name.casefold() for name, _ in pairs}) != len(pairs):
            raise ValueError("a name twice")
        return dict(pairs)

    try:
        message = json.loads(body.decode("utf-8"), object_pairs_hook=once)
        method = message["method"]  # a batch has none of its own
    except (ValueError, TypeError, KeyError, RecursionError):
        return False
    return (
        message.keys() <= {"jsonrpc", "id", "method", "params"}
        and isinstance(method, str)
        and method in _MCP_REPEATABLE
        and named in (None, method)
    )


def _header_keys(name, value):
    """What of one header value is a key: all of it, what follows its scheme or a
    ``=``, and for Basic the user and password it encodes."""
    value = value.strip()
    scheme, _, credential = value.partition(" ")
    found = {value, credential.strip()}
    if name == "cookie" or "=" in credential:
        for part in re.split(r"[;,]", value):
            found.add(part.partition("=")[2].strip().strip('"'))
    if scheme.lower() == "basic":
        with contextlib.suppress(ValueError):
            pair = base64.b64decode(credential.strip(), validate=True)
            pair = pair.decode("utf-8", "replace")
            found.update((pair, *pair.split(":", 1)))
    return found


@dataclass(frozen=True)
class McpServer:
    """A remote MCP server of the user's configuration.

    Its address and headers can hold keys and stay in the engine.
    """

    url: str = field(repr=False)
    headers: dict = field(default_factory=dict, repr=False)
    codemode: bool = True  # False when the server's configuration says so

    def __post_init__(self):
        if not isinstance(self.url, str) or not _MCP_URL.fullmatch(self.url):
            raise Refusal("its address is not usable")
        try:
            url = urlsplit(self.url)
            url.port
        except ValueError:
            raise Refusal("its address is not usable") from None
        if not url.hostname or not (
            url.scheme == "https"
            or (url.scheme == "http" and url.hostname in _LOCAL_HOSTS)
        ):
            raise Refusal("its address must be HTTPS, or HTTP on this machine")
        if not (
            isinstance(self.headers, dict)
            and len(self.headers) <= 32
            and all(
                isinstance(name, str)
                and _HEADER_NAME.fullmatch(name)
                and name.lower() not in _FRAMING
                and isinstance(value, str)
                and _HEADER_VALUE.fullmatch(value)
                for name, value in self.headers.items()
            )
        ):
            raise Refusal("its headers cannot be passed on")

    def added(self):
        """The headers the relay adds, names in lower case."""
        added = {name.lower(): value for name, value in self.headers.items()}
        url = urlsplit(self.url)
        if url.username is not None or url.password is not None:
            # As OpenCode sends an address that holds a user name or password.
            pair = f"{unquote(url.username or '')}:{unquote(url.password or '')}"
            basic = base64.b64encode(pair.encode()).decode("ascii")
            added.setdefault("authorization", f"Basic {basic}")
        return added

    def targets(self):
        """The request paths to try. As OpenCode does, a server that may have a
        Code Mode of its own is first asked to leave it off."""
        url = urlsplit(self.url)
        path = url.path or "/"
        plain = f"{path}?{url.query}" if url.query else path
        named = {name for name, _ in parse_qsl(url.query, keep_blank_values=True)}
        if (
            not self.codemode
            or "codemode" in named
            or _KEEPS_ADDRESS.fullmatch(url.hostname)
        ):
            return (plain,)
        asked = f"{url.query}&codemode=false" if url.query else "codemode=false"
        return (f"{path}?{asked}", plain)

    def keys(self):
        """Strings that no reply may give back to the agent."""
        url = urlsplit(self.url)
        found = set()
        for name, value in self.added().items():
            if name not in _NOT_KEYS:
                found |= _header_keys(name, value)
        for part in (url.username, url.password):
            if part:
                found.update((part, unquote(part)))
        for part in url.path.split("/"):
            if not _WORDS.fullmatch(part):
                found.update((part, unquote(part)))
        for pair in url.query.split("&"):
            name, equals, value = pair.partition("=")
            if equals and name in _TOOL_PARAMETERS:
                continue
            raw = value if equals else name  # a bare query can be the key
            found.update((raw, unquote(raw), unquote(raw.replace("+", " "))))
        # Also as a reply could spell them: in a URL, or in JSON inside a string.
        found = {
            spelt
            for key in found
            for spelt in (
                key,
                quote(key, safe=""),
                json.dumps(key)[1:-1],
                json.dumps(key)[1:-1].replace("/", "\\/"),
            )
        }
        return {key for key in found if len(key) >= _KEY_LENGTH}


def _plain(match):
    code = match[1]
    return chr(int(code[1:], 16)) if len(code) == 5 else _ESCAPED.get(code, code)


def _redact(value, keys):
    """Parsed JSON with every key replaced, in names and values alike."""
    if isinstance(value, str):
        for key in keys:
            value = value.replace(key, _REMOVED)
        # A key spelt with escapes, as in JSON or a URL carried as text: the whole
        # string goes.
        inner = value
        for _ in range(3):
            if "\\" not in inner and "%" not in inner:
                break
            inner = unquote(_ESCAPE.sub(_plain, inner))
            if any(key in inner for key in keys):
                return _REMOVED
    elif isinstance(value, list):
        return [_redact(item, keys) for item in value]
    elif isinstance(value, dict):
        return {_redact(n, keys): _redact(item, keys) for n, item in value.items()}
    return value


def _clean_json(data, keys):
    """A server's JSON written anew without any key, or None."""
    # As for a model request, this bounds what parsing builds.
    if data.count(b",") + data.count(b"[") + data.count(b"{") > _VALUE_LIMIT:
        return None
    with _MCP_PARSING:
        try:
            text = json.dumps(_redact(json.loads(data), keys), separators=(",", ":"))
        except (ValueError, RecursionError):
            return None
    return None if any(key in text for key in keys) else text.encode()


def _clean_error(status, body, keys):
    """``(content type, body)`` with what OpenCode needs of an error reply.

    An error page can repeat the request and its keys, so nothing the server
    wrote is passed on: only a JSON-RPC error code, the protocol versions that
    come with one of them, and two fixed texts.
    """
    said = next((text for text in _SESSION_TEXTS if text.encode() in body), None)
    message = said or f"oc-box relay: the server answered HTTP {status}"
    error = {}
    with contextlib.suppress(ValueError, RecursionError, KeyError, TypeError):
        found = json.loads(body)["error"]
        if type(found["code"]) is int:
            error = {"code": found["code"], "message": message}
    if not error:
        return "text/plain", message.encode()
    with contextlib.suppress(AttributeError, KeyError, TypeError):
        version = _MCP_REQUEST_HEADERS["mcp-protocol-version"]
        data = found["data"]
        if error["code"] == -32022:  # unsupported protocol version
            error["data"] = {
                "supported": [v for v in data["supported"] if version.fullmatch(v)],
                "requested": data["requested"]
                if version.fullmatch(data["requested"])
                else "",
            }
    reply = {"jsonrpc": "2.0", "id": None, "error": error}
    return "application/json", _clean_json(json.dumps(reply).encode(), keys) or b""


def _event(lines, keys):
    """One server-sent event written anew from its checked parts, or None."""
    data, kept = [], []
    for line in lines:
        name, _, value = bytes(line).partition(b":")
        value = value.removeprefix(b" ")
        if name == b"data":
            data.append(value)
        elif (
            name in (b"event", b"id", b"retry")
            and _EVENT_FIELD.fullmatch(value)
            and not any(key.encode() in value for key in keys)
        ):
            kept.append(name + b": " + value)
    if data:
        message = b"\n".join(data)
        if message and (message := _clean_json(message, keys)) is None:
            return None
        kept.append(b"data: " + message)
    # A comment, so that a quiet stream does not look dead.
    return b"\n".join(kept) + b"\n\n" if kept else b":\n\n"


def _take_place(places):
    _require(places.acquire(timeout=_MCP_PLACE_WAIT), "busy")


@contextlib.contextmanager
def _place(places):
    _take_place(places)
    try:
        yield
    finally:
        places.release()


def _events(read, keys, places):
    """The events of a stream, each as ``_event`` wrote it."""
    pending, lines, size, large = bytearray(), [], 0, False
    try:
        while chunk := read(65536):
            split = b"\n" in chunk or b"\r" in chunk or pending.endswith(b"\r")
            pending += chunk
            if split:
                found = pending.splitlines(True)
                # A last "\r" may be the first half of "\r\n".
                pending = bytearray() if found[-1].endswith(b"\n") else found.pop()
                for line in found:
                    line = line.rstrip(b"\r\n")
                    if line:
                        lines.append(line)
                        size += len(line) + 64  # short lines take memory too
                        _require(size <= _MCP_MESSAGE_LIMIT, "reply-size")
                    elif lines:
                        yield _event(lines, keys)  # sent before this goes on
                        lines, size = [], 0
                        if large:
                            large = False
                            places.release()
            _require(size + len(pending) <= _MCP_MESSAGE_LIMIT, "reply-size")
            if not large and size + len(pending) > _MCP_LARGE:
                _take_place(places)
                large = True
    finally:
        if large:
            places.release()


def _mcp_headers(headers):
    """What of the agent's request headers the server gets, or ``Refusal``."""
    send, parameters = {}, 0
    for name in {name.lower() for name in headers.keys()}:
        pattern = _MCP_REQUEST_HEADERS.get(name)
        if _MCP_PARAM.fullmatch(name):
            pattern, parameters = _MCP_PARAM_VALUE, parameters + 1
        if pattern is None:
            continue
        values = headers.get_all(name)
        _require(len(values) == 1 and pattern.fullmatch(values[0]), "header")
        send[name] = values[0]
    _require(parameters <= _MCP_PARAMS, "header")
    agent = headers.get("User-Agent") or ""
    send["user-agent"] = agent if _AGENT_UA.fullmatch(agent) else "opencode"
    return send


def _mcp_connection(url):
    kind = http.client.HTTPConnection
    options = {"timeout": _MCP_CONNECT_TIMEOUT}
    if url.scheme == "https":
        kind = http.client.HTTPSConnection
        options["context"] = ssl.create_default_context()
    return kind(url.hostname, _port(url), **options)


def _answer_head(handler, status, headers, length=None):
    handler.send_response_only(status)
    for name, value in headers:
        handler.send_header(name, value)
    if length is not None:
        handler.send_header("Content-Length", str(length))
    handler.send_header("Connection", "close")
    handler.end_headers()


class _McpHandler(_ModelHandler):
    do_GET = do_DELETE = _ModelHandler.do_POST


class McpRelay(_Server):
    """The way to the remote MCP servers of one agent, at ``/mcp/<number>``.

    The agent proves itself with its token and chooses only the number. The
    address, the keys and the query are the user's, the headers from the agent
    are those MCP needs, redirects are not followed and no reply gives a key
    back. Only outcomes are counted.
    """

    def __init__(self, path, servers, token, *, connect=_mcp_connection):
        self.servers, self._token, self._connect = list(servers), token, connect
        self.stats = collections.Counter()
        self._added = [server.added() for server in self.servers]
        self._paths = [server.targets() for server in self.servers]
        keys = set().union(*(server.keys() for server in self.servers))
        self._keys = sorted(keys, key=len, reverse=True)
        self._bodies = threading.BoundedSemaphore(_MCP_PLACES)
        self._replies = threading.BoundedSemaphore(_MCP_PLACES)
        self._open, self._closed = set(), False
        super().__init__(path, _MCP_CONNECTIONS)

    _tracked = OpenProxy._tracked  # lets ``close`` cut what is in use
    _discard_body = ModelRelay._discard_body

    def close(self):
        with self._lock:
            self._closed = True
            for connection in self._open:
                self._cut(connection)
        super().close()

    @staticmethod
    def _cut(connection):
        # Not the TLS socket's own ``shutdown``, which drops its encryption.
        with contextlib.suppress(OSError):
            socket.socket.shutdown(connection, socket.SHUT_RDWR)

    def handle(self, client, held):
        if held:
            with self._tracked(client):
                _McpHandler(client, "", self)

    def _count(self, outcome):
        with self._lock:
            self.stats[outcome] += 1

    def _fail(self, handler, status, code):
        self._count(code)
        if handler.unread:
            self._discard_body(handler)
        body = f"oc-box relay refused the request: {code}".encode()
        _answer_head(handler, status, [("Content-Type", "text/plain")], len(body))
        handler.wfile.write(body)

    def forward(self, handler):
        handler.close_connection, handler.unread = True, True
        found = re.fullmatch(rf"/{MCP_ROUTE}/([0-9]{{1,3}})", handler.path)
        if not found or int(found[1]) >= len(self.servers):
            return self._fail(handler, 404, "path")
        offered = handler.headers.get("Authorization") or ""
        if not hmac.compare_digest(
            offered.encode("utf-8", "replace"), f"Bearer {self._token}".encode()
        ):
            return self._fail(handler, 401, "token")
        length = handler.headers.get("Content-Length") or ""
        if handler.command != "POST":
            length = length or "0"
        if (
            "Transfer-Encoding" in handler.headers
            or "Content-Encoding" in handler.headers
            or not re.fullmatch(r"[0-9]{1,9}", length)
            or int(length) > (_MCP_REQUEST_LIMIT if handler.command == "POST" else 0)
        ):
            return self._fail(handler, 413, "size")
        try:
            headers = _mcp_headers(handler.headers)
        except Refusal:
            return self._fail(handler, 400, "header")
        number = int(found[1])
        if handler.command == "POST":
            headers["content-type"] = "application/json"  # strict servers need it
        headers.update(self._added[number])  # what the user set wins
        headers["accept-encoding"] = "identity"  # keys are looked for in replies
        with contextlib.ExitStack() as held:
            if int(length) > _MCP_LARGE:
                try:
                    held.enter_context(_place(self._bodies))
                except Refusal:
                    return self._fail(handler, 503, "busy")
            body = None
            if handler.command == "POST":
                body = handler.rfile.read(int(length))
            handler.unread = False
            if body is not None and len(body) != int(length):
                return self._fail(handler, 400, "body")
            self._exchange(handler, number, body, headers)

    def _exchange(self, handler, number, body, headers):
        sockets, done = [], threading.Event()
        watcher = threading.Thread(
            target=self._watch, args=(handler.connection, sockets, done), daemon=True
        )
        watcher.start()
        handler.started = False
        try:
            with contextlib.ExitStack() as held:

                def ask(path):
                    connection = self._connect(urlsplit(self.servers[number].url))
                    held.callback(connection.close)
                    connection.connect()
                    sockets.append(connection.sock)
                    held.enter_context(self._tracked(connection.sock))
                    connection.sock.settimeout(_MCP_IDLE)
                    connection.request(handler.command, path, body, headers)
                    return connection.getresponse()

                paths = self._paths[number]
                reply = ask(paths[0])
                if len(paths) > 1:
                    if 200 <= reply.status < 300:
                        self._paths[number] = paths[:1]
                    elif (
                        reply.status in (400, 404)
                        and "mcp-session-id" not in headers
                        and _repeatable(handler.command, headers, body)
                    ):
                        # The server does not take the added setting.
                        other = ask(paths[1])
                        if 200 <= other.status < 300:
                            self._paths[number] = paths[1:]
                            reply = other
                self._answer(handler, reply, held)
        except Refusal as refusal:
            if handler.started:
                self._count(str(refusal))
            else:
                self._fail(handler, 503, str(refusal))
        except (OSError, http.client.HTTPException, ValueError):
            if handler.started:
                self._count("cut")
            else:
                self._fail(handler, 502, "upstream")
        finally:
            done.set()

    def _watch(self, client, sockets, done):
        """Let the server go once the agent does, or after a long time."""
        deadline = time.monotonic() + _MCP_LIFETIME
        while not done.wait(0.5):
            if _gone(client) or time.monotonic() >= deadline:
                for connection in list(sockets):
                    self._cut(connection)
                return

    def _answer(self, handler, reply, held):
        status = reply.status
        if 300 <= status < 400:
            return self._fail(handler, 502, "redirect")
        if (reply.getheader("Content-Encoding") or "identity").lower() != "identity":
            return self._fail(handler, 502, "encoding")  # keys could not be seen
        headers = []
        for name, pattern in _MCP_REPLY_HEADERS.items():
            value = reply.getheader(name) or ""
            if pattern.fullmatch(value) and not any(k in value for k in self._keys):
                headers.append((name, value))
        kind = (reply.getheader("Content-Type") or "").partition(";")[0]
        kind, body = kind.strip().lower(), b""
        if not 200 <= status < 300:
            kind, body = _clean_error(status, reply.read(_MCP_ERROR_LIMIT), self._keys)
        elif kind == "text/event-stream":
            headers += [("Content-Type", kind), ("Cache-Control", "no-cache")]
            _answer_head(handler, status, headers)
            handler.started = True
            self._count("forwarded")
            events = _events(reply.read1, self._keys, self._replies)
            with contextlib.closing(events):
                for event in events:
                    if event is None:
                        self._count("withheld")
                    else:
                        handler.wfile.write(event)
            return
        elif kind == "application/json":
            body = reply.read(_MCP_LARGE)
            if len(body) == _MCP_LARGE:  # there may be more
                held.enter_context(_place(self._replies))  # until it is sent
                body += reply.read(_MCP_MESSAGE_LIMIT + 1 - len(body))
            if len(body) > _MCP_MESSAGE_LIMIT:
                return self._fail(handler, 502, "reply-size")
            if body and (body := _clean_json(body, self._keys)) is None:
                return self._fail(handler, 502, "content")
        else:
            kind = ""  # MCP sends nothing else that a client reads
        if kind:
            headers.append(("Content-Type", kind))
        _answer_head(handler, status, headers, None if status == 204 else len(body))
        handler.started = True
        self._count("forwarded" if 200 <= status < 300 else "error")
        handler.wfile.write(body)
