"""One Factory run's agents, inside the workspace container.

The coordinator on the host starts this with ``podman exec`` and speaks JSON
lines on its standard streams: requests ``{"seq","op","args"}``, replies
``{"seq","ok","data"}`` or ``{"seq","ok","error","detail","uncertain"}``, and
events ``{"event","agent",...}``. The engine runs the agents, their relays,
network gate and note sockets; the coordinator makes every decision.

Model and MCP server keys are read here, from the workspace's own OpenCode
server, and stay in this process's memory. When the stream ends, or nothing arrives for a minute,
every agent is stopped. An apply that is writing is finished first.
"""

import base64
import contextlib
import http.client
import json
import os
import pwd
import re
import secrets
import signal
import stat
import sys
import threading
import time
from urllib.parse import urlencode, urlsplit

if __package__:
    from . import (
        factory_agent,
        factory_engine_stages,
        factory_needs,
        factory_relay,
        factory_sandbox,
        factory_setup,
    )
    from .factory_text import LINE_ROOM, fitting, fitting_end, line_size
else:
    import factory_agent
    import factory_engine_stages
    import factory_needs
    import factory_relay
    import factory_sandbox
    import factory_setup
    from factory_text import LINE_ROOM, fitting, fitting_end, line_size


LINE_LIMIT = 1024 * 1024
PING_SECONDS = 60
POLL_SECONDS = 0.5
HOLD_SECONDS = 120
PENDING_HOSTS = 8  # questions waiting at once, per agent
ASKED_HOSTS = 20  # distinct hosts one agent may ask about
NOTE_PORT = 47814
_KEYED = 100  # local MCP servers the user can allow their environment
SERVERS_SECONDS = 60  # for an agent's MCP servers before its first prompt
BACKGROUND_SECONDS = 120  # before a command left running no longer keeps an agent
_SUBAGENTS = 16  # whose activity is shown
NOTES_PER_AGENT, NOTES_PER_RUN = 10, 40
_NOTE_BYTES = 500
# Of factory_orch_protocol: what one question can show its user.
_COMMAND_BYTES, _COMMAND_PARTS = 32 * 1024, 64
_NOTE_TARGETS = ("coordinator", "all", "t1", "t2", "t3", "t4", "t5", "t6")
_NOTE_KINDS = ("finding", "interface", "blocker", "question")
_REPLY_LIMIT = 200 * 1024  # of an agent's final reply; less if escapes fill a line
_API_LIMIT = 16 * 1024 * 1024
_MODELS = 3000
_ROOT = ".local/state/oc-box-factory/runs"
# An empty folder of ours: OpenCode's catalog there has no project config.
_NEUTRAL = ".local/state/oc-box-factory/neutral"
# A folder's model list loads after it is first asked for. _LOAD_SECONDS bounds
# that for both folders together, below the coordinator's limit on the call, and
# _SETTLE_SECONDS what a loaded one may still get from a provider's server.
_LOAD_SECONDS, _SETTLE_SECONDS, _SETTLE_POLL = 90, 10, 0.3
_PERMISSION = re.compile(r"per_[A-Za-z0-9]{1,64}")
_WRITERS = ("stage-recover", "stage-write")  # they change the user's checkout
# They change a run's stored results, so "end" answers only once they are over.
_RESULT_WRITERS = (
    "stage-combine",
    "stage-resolved",
    "stage-fixed",
    "stage-move",
    "stage-describe",
    "stage-round",
    "stage-keep",
    "stage-adopt",
)
# An ending engine takes none of these: nothing would wait for it any more.
_CLOSED_AT_END = (*_WRITERS, *_RESULT_WRITERS, "remove")
_CHECKOUT_FILES = re.compile(r"[^\0]{1,255}")
_LINKS, _LINK_CHARS = 200, 1000  # of one commit, what the coordinator is told
_INSTRUCTIONS = 256 * 1024  # of the project's own, for an agent that reads none
# An engine program folder, how a process shows which one it runs (a path in it,
# or the digest in the loader's own code), and what such a folder holds.
_PROGRAM = re.compile(r"engine-([0-9a-f]{32})")
_RUNNING = re.compile(rb'engine-([0-9a-f]{32})|DIGEST = "([0-9a-f]{64})"')
_PROGRAM_FILE = re.compile(r"[a-z_]+\.py(\.[0-9]+)?")
# The only environment variable that may sign Copilot in. GITHUB_TOKEN and
# GH_TOKEN serve other purposes and are never read for it.
_COPILOT_VARIABLE = "COPILOT_GITHUB_TOKEN"
# GitHub's tokens: none of them signs any other provider in.
_GITHUB_VARIABLES = (_COPILOT_VARIABLE, "GITHUB_TOKEN", "GH_TOKEN")
# A model the project's config defines, redirects or gives another key.
_PROJECT_MODEL = "project-model"
# A list that has not loaded, about which nothing can be said.
_LOADING = "loading"
# Variant fields that select reasoning behaviour; nothing else is copied.
_VARIANT_SETTINGS = (
    "reasoningEffort",
    "reasoningSummary",
    "include",
    "textVerbosity",
    "thinking",
    "effort",
)
_VARIANT_BODY = (
    "reasoning_effort",
    "reasoning",
    "thinking",
    "output_config",
    "verbosity",
)

# Catalog packages that speak one of the relay's three request formats.
_PACKAGES = {
    **dict.fromkeys(
        (
            "@opencode/ai/providers/anthropic",
            "@opencode/ai/providers/anthropic-compatible",
            "@opencode/ai/providers/minimax/messages",
            "aisdk:@ai-sdk/anthropic",
        ),
        "anthropic",
    ),
    **dict.fromkeys(
        (
            "@opencode/ai/providers/openai/responses",
            "@opencode/ai/providers/openai-compatible/responses",
            "@opencode/ai/providers/meta/responses",
            "aisdk:@ai-sdk/openai",
        ),
        "openai-responses",
    ),
    **dict.fromkeys(
        (
            "@opencode/ai/providers/openai-compatible",
            "@opencode/ai/providers/openai/chat",
            "@opencode/ai/providers/alibaba/chat",
            "@opencode/ai/providers/baseten",
            "@opencode/ai/providers/cerebras",
            "@opencode/ai/providers/cohere/chat",
            "@opencode/ai/providers/deepinfra",
            "@opencode/ai/providers/deepseek",
            "@opencode/ai/providers/digitalocean",
            "@opencode/ai/providers/fireworks",
            "@opencode/ai/providers/groq",
            "@opencode/ai/providers/mistral",
            "@opencode/ai/providers/moonshot/chat",
            "@opencode/ai/providers/openrouter",
            "@opencode/ai/providers/togetherai",
            "@opencode/ai/providers/venice",
            "@opencode/ai/providers/vercel-ai-gateway",
            "@opencode/ai/providers/xai",
            "@opencode/ai/providers/zai-coding-plan/chat",
            "@opencode/ai/providers/zai/chat",
            "aisdk:@ai-sdk/openai-compatible",
        ),
        "openai-chat",
    ),
}


class Fault(Exception):
    """An operation failed; ``uncertain`` means it may have taken effect."""

    def __init__(self, code, detail="", *, uncertain=False):
        self.code, self.detail, self.uncertain = code, detail, uncertain
        super().__init__(code)


# ---- the workspace's own server -------------------------------------------------
class Workspace:
    """Read from the workspace's OpenCode server, over its loopback port."""

    def __init__(self, port, password, project):
        self.port, self.project = int(port), project
        self._authorization = "Basic " + base64.b64encode(
            f"opencode:{password}".encode()
        ).decode("ascii")

    def get(self, path, *, location=False, kind=dict):
        if location:  # True: the project; else that directory
            directory = self.project if location is True else location
            path += "?" + urlencode({"location[directory]": directory})
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Authorization": self._authorization,
                    "Accept-Encoding": "identity",
                },
            )
            response = connection.getresponse()
            body = response.read(_API_LIMIT + 1)
            if response.status != 200 or len(body) > _API_LIMIT:
                raise Fault("server")
            value = json.loads(body)
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            raise Fault("server") from None
        finally:
            connection.close()
        if not isinstance(value, kind):
            raise Fault("server")
        return value

    def loaded(self, location):
        """Whether a folder has loaded. Until its plugins have all run its model
        list is only partly there, and OpenCode lists none of them."""
        return bool(_items(self.get("/api/plugin", location=location).get("data")))


def _items(value):
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _plain_url(value):
    """A base URL without user info or query, which could hold a key."""
    if not isinstance(value, str) or "${" in value:
        return None
    try:
        url = urlsplit(value)
    except ValueError:
        return None
    if "@" in url.netloc or url.query or url.fragment:
        return None
    return value


def _public_variant(variant):
    """Only what selects a variant; anything else could hold a secret."""
    public = {"id": variant["id"]}
    for field, allowed in (("settings", _VARIANT_SETTINGS), ("body", _VARIANT_BODY)):
        value = variant.get(field)
        if isinstance(value, dict):
            public[field] = {key: value[key] for key in allowed if key in value}
    return public


def _copilots_own(entry):
    """Whether ``entry`` points at one of GitHub's own Copilot hosts."""
    url = str(entry["settings"].get("baseURL") or "").removesuffix("/v1")
    try:
        factory_relay.copilot_origin(url)
    except factory_relay.RouteError:
        return False
    return True


def _billed(entry):
    """The model ID a request for ``entry`` is sent with."""
    return entry.get("modelID") or entry["id"]


def _enterprise_host(entry):
    """Whether ``entry`` points where an enterprise's Copilot would be."""
    host = urlsplit(entry["settings"].get("baseURL") or "").hostname or ""
    return host.startswith("copilot-api.")


def _public_entry(entry):
    """A catalog model without its configured key, headers or request body."""
    settings = entry.get("settings") if isinstance(entry.get("settings"), dict) else {}
    base = _plain_url(settings.get("baseURL"))
    public = {
        key: entry[key]
        for key in (
            "providerID",
            "id",
            "modelID",
            "name",
            "enabled",
            "type",
            "package",
            "capabilities",
            "limit",
        )
        if key in entry
    }
    public["settings"] = {"baseURL": base} if base else {}
    public["configured"] = isinstance(settings.get("apiKey"), str)
    public["variants"] = [
        _public_variant(variant)
        for variant in _items(entry.get("variants"))
        if isinstance(variant.get("id"), str)
    ]
    return public


def read_provider_secret(workspace, entry, integration, variables, neutral):
    """The only code that reads a secret, and only for the chosen provider.

    The caller has checked that ``entry`` goes where the user's own setup sends
    it. It follows OpenCode's order: the active stored sign-in of
    ``integration``, else the model's configured key, else one of ``variables``
    in the workspace server's environment. A configured key must be the one
    without the project's config, as read in the ``neutral`` folder, and both
    must still list the model. GitHub's token variables are read for no other
    provider than GitHub Copilot, and for it only ``COPILOT_GITHUB_TOKEN``, only
    for a real Copilot host. Every other secret is dropped before it returns, and
    nothing secret is logged or raised.
    Returns ``(stored entries, key or None)``.
    """
    provider, ident = entry["providerID"], entry["id"]

    def configured(location):
        """Whether the folder lists the model, and its configured key."""
        reply = workspace.get("/api/model", location=location)
        for item in _items(reply.get("data")):
            if item.get("providerID") == provider and item.get("id") == ident:
                settings = item.get("settings")
                key = settings.get("apiKey") if isinstance(settings, dict) else None
                return True, key if isinstance(key, str) else None
        return False, None

    entries = [
        item
        for item in _items(workspace.get("/api/credential").get("data"))
        if item.get("integrationID") == integration and item.get("active") is True
    ]
    if entries:
        return entries, None
    if provider == factory_relay.COPILOT:
        # Refuses any place but a real Copilot host, before the token is read.
        url = str(entry["settings"].get("baseURL", ""))
        factory_relay.copilot_origin(url.removesuffix("/v1"))
        variables = [n for n in variables if n == _COPILOT_VARIABLE.encode()]
    else:
        listed, key = configured(True)
        own_listed, own_key = configured(neutral)
        # Both listed it when it was chosen: one that does not now is loading.
        if not (listed and own_listed):
            raise Fault("model", _LOADING)
        if key != own_key:
            loaded = workspace.loaded(True) and workspace.loaded(neutral)
            raise Fault("model", _PROJECT_MODEL if loaded else _LOADING)
        if key is not None:
            return [], key
        variables = [n for n in variables if n.decode() not in _GITHUB_VARIABLES]
    if variables:
        # Environment keys are in no reply: read the named one from the server.
        found = {}
        with contextlib.suppress(OSError, TypeError, ValueError):
            pid = int(workspace.get("/api/info").get("pid"))
            with open(f"/proc/{pid}/environ", "rb") as handle:
                for item in handle.read(1 << 20).split(b"\0"):
                    name, separator, value = item.partition(b"=")
                    if separator and name in variables and value:
                        found[name] = value
        for name in variables:
            if name in found:
                return [], found[name].decode("utf-8", "replace")
    return [], None


class Catalog:
    """The workspace's model catalog, with every secret dropped on arrival.

    ``route`` turns one model reference into a relay route, as OpenCode itself
    would resolve it, through ``read_provider_secret``.
    """

    def __init__(self, workspace, neutral, wanted=()):
        self._workspace, self._neutral = workspace, neutral
        deadline = time.monotonic() + _LOAD_SECONDS
        workspace.loaded(neutral)  # asked now, to load beside the project's folder
        # An account's Copilot models arrive after the built-in list.
        refs = [ref.partition("#")[0].partition("/") for ref in wanted]
        chosen = {(provider, ident): None for provider, _, ident in refs}
        self.models, self.providers, self.integrations = self._read_loaded(
            True, chosen, deadline
        )
        # The same without the project's config: where the user's own setup and
        # OpenCode's catalog send each model, and which variables sign it in.
        # A provider's server may owe a chosen model here too, and an
        # enterprise's Copilot address arrives once GitHub has answered.
        expected = {k: v for k, v in chosen.items() if k[0] != factory_relay.COPILOT}
        expected.update(
            ((m.get("providerID"), m.get("id")), (m.get("package"), m["settings"]))
            for m in self.models
            if m.get("providerID") == factory_relay.COPILOT and _enterprise_host(m)
        )
        models, self.own_providers, self.own_integrations = self._read_loaded(
            neutral, expected, deadline
        )
        self.own = {}  # provider: {model ID: entry}
        for m in models:
            self.own.setdefault(str(m.get("providerID")), {})[str(m.get("id"))] = m

    def _read_loaded(self, location, expected, deadline):
        """``_read`` of a folder once its model list has loaded.

        The list fills as the folder's plugins run, built-in models first and
        configured providers later, so that it stops changing proves nothing
        before they have run. After that, wait for it to stop changing and to
        show the ``expected`` models, each with that ``(package, settings)`` or
        any for None, but not for ever. A folder that never loads is refused.
        """
        previous = patience = None
        while True:
            if self._workspace.loaded(location):
                patience = patience or time.monotonic() + _SETTLE_SECONDS
                read = self._read(location)
                found = {
                    (m.get("providerID"), m.get("id")): (
                        m.get("package"),
                        m["settings"],
                    )
                    for m in read[0]
                }
                shown = all(
                    k in found and v in (None, found[k]) for k, v in expected.items()
                )
                settled = found and found == previous and shown
                if settled or time.monotonic() >= patience:
                    return read
                previous = found
            elif time.monotonic() >= deadline:
                raise Fault("model", _LOADING)
            else:
                previous = patience = None
            time.sleep(_SETTLE_POLL)

    def _read(self, location):
        def items(path):
            return _items(self._workspace.get(path, location=location).get("data"))

        models = [_public_entry(entry) for entry in items("/api/model")]
        providers = {
            item.get("id"): item.get("integrationID") or item.get("id")
            for item in items("/api/provider")
        }
        # Connection types and names only; this route returns no secret values.
        integrations = {
            item.get("id"): [
                {key: str(c.get(key, "")) for key in ("type", "name", "method")}
                for c in _items(item.get("connections"))
            ]
            for item in items("/api/integration")
        }
        return models, providers, integrations

    def chat_models(self):
        for entry in self.models:
            if (
                entry.get("enabled") is True
                and entry.get("type") in (None, "chat")
                and isinstance(entry.get("providerID"), str)
                and isinstance(entry.get("id"), str)
                and "/" not in entry["providerID"]
                and "#" not in entry["id"]
            ):
                yield entry

    def _connections(self, provider):
        """Copilot's as listed; any other's without the project's config."""
        providers, integrations = self.own_providers, self.own_integrations
        if provider == factory_relay.COPILOT:
            providers, integrations = self.providers, self.integrations
        integration = providers.get(provider, provider)
        return integration, integrations.get(integration, [])

    def _mine(self, entry):
        """The user's own definition of ``entry``; None when the project's config
        defines it, or changes where it goes or which model is paid for."""
        mine = self.own.get(entry["providerID"], {}).get(entry["id"])
        if mine is None or (mine.get("package"), mine["settings"], _billed(mine)) != (
            entry.get("package"),
            entry["settings"],
            _billed(entry),
        ):
            return None
        return mine

    def _copilot_address(self, entry):
        """None when Copilot's sign-in may go where ``entry`` points, else the
        refusal code."""
        # An account's models may not be listed there yet; each is its own name.
        mine = self.own.get(factory_relay.COPILOT, {}).get(entry["id"])
        if _billed(entry) != (_billed(mine) if mine else entry["id"]):
            return _PROJECT_MODEL
        if _copilots_own(entry):
            return None  # whoever chose it
        if self._mine(entry) is None:
            return _PROJECT_MODEL
        # The user's own setup: an enterprise's host, which the route checks.
        return None if _enterprise_host(entry) else "route"

    def supported(self, entry):
        """Whether a route looks possible; no secret is read for this."""
        provider = entry["providerID"]
        integration, connections = self._connections(provider)
        stored = [c for c in connections if c["type"] == "credential"]
        if provider == factory_relay.COPILOT:
            signed_in = bool(stored) or any(
                c["type"] == "env" and c["name"] == _COPILOT_VARIABLE
                for c in connections
            )
            return (
                signed_in
                and entry.get("package") in factory_relay._COPILOT_APIS
                and entry["id"] != "auto"
                and self._copilot_address(entry) is None
            )
        mine = self._mine(entry)
        if (
            mine is None
            or provider in factory_relay.OAUTH_PROVIDERS
            or integration == factory_relay.COPILOT  # its sign-in goes nowhere else
            or entry.get("package") not in _PACKAGES
            or not entry["settings"].get("baseURL")
        ):
            return False
        if stored:
            return any(c["method"] == "key" for c in stored)
        return mine["configured"] == entry["configured"] and (
            entry["configured"]
            or any(
                c["type"] == "env" and c["name"] not in _GITHUB_VARIABLES
                for c in connections
            )
        )

    def _refusal(self, entry):
        """Why ``supported`` says no, as a route error code."""
        provider, package = entry["providerID"], entry.get("package")
        if provider == factory_relay.COPILOT:
            if entry["id"] == "auto":
                return "auto"
            if refused := self._copilot_address(entry):
                return refused
            return "signin" if package in factory_relay._COPILOT_APIS else "model"
        mine = self._mine(entry)
        if mine is None:
            return _PROJECT_MODEL
        _, connections = self._connections(provider)
        if provider in factory_relay.OAUTH_PROVIDERS or any(
            c["type"] == "credential" and c["method"] != "key" for c in connections
        ):
            return "oauth"
        if package not in _PACKAGES:
            return "route"
        stored = any(c["type"] == "credential" for c in connections)
        if not stored and mine["configured"] != entry["configured"]:
            return _PROJECT_MODEL
        return "credential"

    def route(self, ref):
        """``(route, variant entry or None)`` for ``provider/model[#variant]``."""
        provider, _, rest = ref.partition("/")
        ident, _, variant = rest.partition("#")
        matches = [
            entry
            for entry in self.chat_models()
            if entry["providerID"] == provider and entry["id"] == ident
        ]
        if len(matches) != 1:
            raise factory_relay.RouteError("model")
        entry, chosen = matches[0], None
        if variant:
            chosen = next((v for v in entry["variants"] if v["id"] == variant), None)
            if chosen is None:
                raise factory_relay.RouteError("model")
        if not self.supported(entry):
            code = self._refusal(entry)
            if code == _PROJECT_MODEL:  # the relay has no words for this one
                raise Fault("model", code)
            raise factory_relay.RouteError(code)
        integration, connections = self._connections(provider)
        entries, key = read_provider_secret(
            self._workspace,
            entry,
            integration,
            [c["name"].encode() for c in connections if c["type"] == "env"],
            self._neutral,
        )
        try:
            if provider == factory_relay.COPILOT:
                if key:  # from the environment, as the credential the route takes
                    entries = [
                        {
                            "integrationID": factory_relay.COPILOT,
                            "active": True,
                            "value": {"type": "key", "key": key},
                        }
                    ]
                route = factory_relay.CopilotRoute.from_native(ident, [entry], entries)
            else:
                if entries:
                    value = entries[0].get("value")
                    if not (
                        isinstance(value, dict) and value.get("type") in ("key", "api")
                    ):
                        raise factory_relay.RouteError("oauth")
                    key = value.get("key")
                if not key:
                    raise factory_relay.RouteError("credential")
                limit = entry.get("limit") or {}
                route = factory_relay.ModelRoute(
                    provider,
                    entry.get("modelID") or ident,
                    _PACKAGES[entry["package"]],
                    entry["settings"]["baseURL"],
                    key,
                    context=limit.get("context") or 128000,
                    output=limit.get("output") or 32000,
                )
        except (AttributeError, KeyError, TypeError):
            raise factory_relay.RouteError("model") from None
        if chosen is not None and route.key in json.dumps(chosen):
            raise factory_relay.RouteError("credential")
        return route, chosen

    def listing(self):
        found = []
        for entry in self.chat_models():
            supported = self.supported(entry)
            found.append(
                {
                    "model": f"{entry['providerID']}/{entry['id']}",
                    "label": str(entry.get("name") or entry["id"])[:200],
                    "supported": supported,
                    "refusal": None if supported else self._refusal(entry),
                    "variants": [str(v["id"]) for v in entry["variants"][:24]],
                }
            )
        found.sort(key=lambda item: (not item["supported"], item["model"]))
        return found[:_MODELS]


# ---- agents ---------------------------------------------------------------------
class EngineAgent(factory_agent.Agent):
    """An agent the engine can cancel from another thread, with its extras."""

    def __init__(
        self, *args, project_config=True, variant=None, variant_entry=None, **kwargs
    ):
        super().__init__(*args, **kwargs)
        self.project_config = project_config
        self.variant, self._variant_entry = variant, variant_entry
        self.cancelled = False

    def environment(self, box=None):
        env = super().environment(box)
        if not self.project_config:
            # A reviewer takes no setup or instructions from the checkout.
            env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
        return env

    def opencode_config(self):
        config = super().opencode_config()
        if self._variant_entry and not isinstance(
            self.route, factory_relay.CopilotRoute
        ):
            models = config["providers"][self.route.provider]["models"]
            models[self.route.model]["variants"] = [self._variant_entry]
        return config

    def prepare(self, commands, **options):
        def filled(part):
            return part.replace("{venv}", self.venv).replace("{box}", self.box)

        return super().prepare(
            [[filled(part) for part in argv] for argv in commands], **options
        )

    def _spec(self, argv, **spec):
        if self.cancelled:  # nothing more may start
            raise factory_sandbox.Refused("setup")
        return super()._spec(argv, **spec)

    def cancel(self):
        """Stop everything the agent runs, also from under a running step."""
        self.cancelled = True
        with contextlib.suppress(Exception):
            self.stop()


class Member:
    """One coordinator-visible agent and what its watcher has seen."""

    def __init__(self, ident, agent):
        self.id, self.agent = ident, agent
        self.session = None
        self.lock = threading.Lock()  # sending a prompt against seeing the turn end
        self.prompts = []  # message IDs sent
        self.ended = (None, "")  # the last idle message and the limit it hit
        self.seen = set()
        self.parts = set()  # reported (message, part)
        self.requests = ()
        self.asking = {}  # request: the session that asked
        self.quiet, self.background = None, None  # an end seen quiet once
        self.reported = None
        self.latest = ""
        self.stopping = threading.Event()
        self.watcher = None
        self.folder = ident
        self.attempt = 1  # which try at its task this is
        self.used = (0, 0)  # model requests and tokens last reported
        self.notes = 0
        self.tools, self.requests_made = (), 0
        self.proxy = self.listener = self.mcp = None
        self.hosts = {}  # host: [answered event, allow, expired]
        self.denied = set()
        self.asked = 0

    def close_sockets(self):
        for entry in list(self.hosts.values()):
            entry[0].set()
        for server in (self.proxy, self.listener, self.mcp):
            if server is not None:
                server.close()


class NoteSocket:
    """Where one agent's note and request tools arrive; the socket names the
    sender. ``handle`` returns ``(ok, message)``."""

    def __init__(self, path, handle):
        self.path, self._handle = path, handle
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        self._listener = factory_relay.unix_listener(path)
        self._slots = threading.BoundedSemaphore(4)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(client,), daemon=True).start()

    def _one(self, client):
        with client, contextlib.suppress(Exception):
            if not self._slots.acquire(blocking=False):
                return
            try:
                client.settimeout(10)
                with client.makefile("rb") as stream:
                    value = json.loads(stream.readline(8192))
                ok, message = self._handle(value)
                reply = {"ok": ok, "message": message}
                client.sendall(json.dumps(reply).encode() + b"\n")
            finally:
                self._slots.release()

    def close(self):
        with contextlib.suppress(OSError):
            self._listener.close()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.path)


def _server_names(value):
    """The local MCP servers the user listed, as an operation names them."""
    if not (
        isinstance(value, list)
        and len(value) <= _KEYED
        and all(isinstance(name, str) for name in value)
    ):
        raise Fault("engine", "keyed")
    return frozenset(value)


def _write_note_tool(agent):
    """Copy the agent's tools into its box, after any installation in it."""
    with open(os.path.join(os.path.dirname(__file__), "factory_note.py"), "rb") as file:
        source = file.read()
    folder = os.open(
        os.path.join(agent.box, "config"),
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
    )
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        descriptor = os.open("factory_note.py", flags, 0o600, dir_fd=folder)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(source)
    finally:
        os.close(folder)


def _describe(part):
    """One line about a tool call, for the transcript."""
    state = part.get("state") if isinstance(part.get("state"), dict) else {}
    value = state.get("input") if isinstance(state.get("input"), dict) else {}
    keys = ("command", "path", "filePath", "pattern", "url", "query")
    keys += ("description", "text", "code")  # a subagent's task, a note, a script
    hint = next((str(value[key]) for key in keys if value.get(key)), "")
    text = f"{part.get('name', 'tool')} {hint}".strip()
    if state.get("status") == "error":
        error = state.get("error") if isinstance(state.get("error"), dict) else {}
        text += f" — {error.get('message', 'failed')}"
    return text[:2000]


def _first_line(text):
    return str(text).strip().split("\n", 1)[0][:200]


def _question(item, session):
    """One permission request as the coordinator hears of it."""
    resources = [str(r) for r in item.get("resources") or []]
    complete = (
        len(resources) <= _COMMAND_PARTS
        and sum(len(r.encode("utf-8", "replace")) for r in resources) <= _COMMAND_BYTES
    )
    if not complete:  # it can only be denied: its start will do
        resources = [r[:1000] for r in resources[:16]]
    subagent = "A subagent asks. " if item.get("sessionID") != session else ""
    return {
        "id": str(item["id"]),
        "action": str(item.get("action", ""))[:200],
        "resources": resources,
        # A cut list is never approved from an earlier grant.
        "complete": complete,
        "save": [str(r)[:1000] for r in item.get("save") or []][:16],
        "message": subagent + str(item.get("message") or "")[:900],
    }


def _questions(pending, session):
    """The pending requests, as many as fit one event; the rest follow once some
    are answered."""
    questions, room = [], LINE_LIMIT // 2
    for item in pending[:16]:
        question = _question(item, session)
        room -= len(json.dumps(question))
        if questions and room < 0:
            break
        questions.append(question)
    return questions


def _old_home(home):
    """The passwd home, where 2.1.338.dev0 stored runs, if it is another place."""
    try:
        old = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
    except KeyError:
        return None
    return None if old == home else old


def _programs_in_use(proc):
    """The digests of the folders any process here runs from, or None when not
    every process can be seen."""
    used = set()
    for name in os.listdir(proc):
        if not name.isdecimal():
            continue
        try:
            with open(os.path.join(proc, name, "cmdline"), "rb") as stream:
                command = stream.read()
        except (FileNotFoundError, ProcessLookupError):
            continue  # it ended
        except OSError:
            return None
        used.update(
            (folder or digest[:32]).decode()
            for folder, digest in _RUNNING.findall(command)
        )
    return used


def _open_below(home, relative):
    """A folder below ``home``, reached through no link."""
    flags = os.O_RDONLY | os.O_DIRECTORY
    folder = os.open(home, flags)
    try:
        for part in relative.split(os.sep):
            step = os.open(part, flags | os.O_NOFOLLOW, dir_fd=folder)
            os.close(folder)
            folder = step
    except OSError:
        os.close(folder)
        raise
    return folder


def _remove_program(parent, name):
    """Remove one program folder if it holds only what an engine writes."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        folder = os.open(name, flags, dir_fd=parent)
    except OSError:
        return False
    try:
        files = os.listdir(folder)
        if os.fstat(folder).st_uid != os.getuid() or not all(
            _PROGRAM_FILE.fullmatch(item)
            and stat.S_ISREG(
                os.stat(item, dir_fd=folder, follow_symlinks=False).st_mode
            )
            for item in files
        ):
            return False
        for item in files:
            os.unlink(item, dir_fd=folder)
        os.rmdir(name, dir_fd=parent)
        return True
    except OSError:
        return False
    finally:
        os.close(folder)


def prune_programs(base, own, proc="/proc", *, old_home=None):
    """Remove the engine program folders that nothing can still be using, keeping
    ``own``, from ``base`` and from where 2.1.338.dev0 kept them below
    ``old_home``. Whatever is unexpected stays. Returns how many went.

    Only ``own`` can be started again meanwhile: a workspace has one coordinator.
    """
    mine = _PROGRAM.fullmatch(os.path.basename(own))
    if mine is None or os.path.dirname(own) != os.path.realpath(base):
        return 0
    folders = [os.open(base, os.O_RDONLY | os.O_DIRECTORY)]
    try:
        if old_home is not None:
            with contextlib.suppress(OSError):
                folders.append(_open_below(old_home, os.path.dirname(_ROOT)))
        # Listed first: a process started later is seen below.
        listed = [(folder, os.listdir(folder)) for folder in folders]
        used = _programs_in_use(proc)
        if used is None:
            return 0
        used.add(mine[1])
        return sum(
            _remove_program(folder, name)
            for folder, names in listed
            for name in names
            if (found := _PROGRAM.fullmatch(name)) and found[1] not in used
        )
    finally:
        for folder in folders:
            os.close(folder)


class Engine:
    """``project``, ``home``, ``old_home``, ``run_dir``, ``new_agent``, ``result``
    and ``stop`` are also the stages' view of the engine."""

    def __init__(self, sink):
        self.sink = sink
        self._write = threading.Lock()
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.mode, self.keep = "tool", True
        self.project = self.home = self.root = self.run_dir = self.run_id = None
        self.old_home = None
        # The stages' folder when it is not the run folder, and whether it is a
        # round's candidate; a round also has an allowance of its own.
        self.stage_dir, self.round, self.budget = None, False, None
        self.allowance = None  # the round's own (requests, tokens)
        self.local_limits = 1  # the user's multiplier for local models
        self.export = None  # what ``stage-describe`` prepared for the host
        self.workspace = None
        self.setups, self._loading = {}, threading.Lock()  # by (keyed, mcp)
        self.unlisted = None  # the project's local servers that are not listed
        self.routes = {}  # model reference: (route, variant entry)
        self.services = factory_relay.Services()  # enabled for the run
        self.host_networks = (
            factory_relay.HostNetworks()
        )  # as the coordinator reports them
        self.members = {}
        self.opening = set()  # agent IDs whose ``open`` has not returned
        self.copies = []  # agents made for the stages
        self.ended = False  # its agents are being stopped: no new copy or write
        self.results = {}
        self.shots = {}  # (result, check argv): [(size, PNG)], see the stages
        self.writers, self.result_writers = [], []
        self.notes = self.requests_made = 0
        self.installing, self.installs = threading.Lock(), []

    # ---- stage seam ----------------------------------------------------------
    def new_agent(self, name):
        agent = EngineAgent(
            self.root,
            self.run_id,
            name,
            self.project,
            None,
            home=self.home,
            public=self.host_networks.public,
        )
        with self.lock:
            if self.ended:
                raise Fault("engine", "ended")
            self.copies.append(agent)
        return agent

    def result(self, agent_id):
        with self.lock:
            return self.results[agent_id]

    # ---- output --------------------------------------------------------------
    def send(self, value):
        if notes := factory_sandbox.take_notes():
            value = {**value, "diagnostics": notes}
        data = json.dumps(value, separators=(",", ":")).encode() + b"\n"
        if len(data) > LINE_LIMIT:
            if "seq" not in value:
                return
            data = (
                json.dumps({"seq": value["seq"], "ok": False, "error": "engine"}) + "\n"
            ).encode()
        try:
            with self._write:
                self.sink.write(data)
                self.sink.flush()
        except (OSError, ValueError):
            self.stop.set()

    def emit(self, event, agent, **fields):
        self.send({"event": event, "agent": agent, **fields})

    def _tell(self, member, event, **fields):
        """``emit`` for ``member``, naming a later try so that nothing of an
        earlier one is taken for it."""
        if member.attempt > 1:
            fields["attempt"] = member.attempt
        self.emit(event, member.id, **fields)

    # ---- setup ---------------------------------------------------------------
    def op_init(self, args):
        self.mode, self.run_id = args["mode"], args["run_id"]
        self.project = os.path.realpath(args["project"])
        self.home = os.path.realpath(os.environ["HOME"])  # the bootstrap checked it
        os.environ["HOME"] = self.home
        self.old_home = _old_home(self.home)
        self.root = os.path.join(self.home, _ROOT)
        self.run_dir = os.path.join(self.root, self.run_id)
        if allowance := args.get("budget"):
            self.allowance = allowance["requests"], allowance["tokens"]
            self.budget = factory_relay.Budget(*self.allowance)
        factor = args.get("local_limits")
        if factor == "off" or type(factor) is int and 1 <= factor <= 100:
            self.local_limits = factor
        if args.get("port"):
            self.workspace = Workspace(args["port"], args["password"], self.project)
        if self.mode == "run":
            os.makedirs(self.run_dir, 0o700, exist_ok=True)
            # Keeps the folder while agents' own folders come and go.
            with open(os.path.join(self.run_dir, "run"), "a"):
                pass
        sandbox, sockets = None, True
        try:
            sockets = factory_sandbox.unix_sockets(factory_sandbox.check_host())
            factory_sandbox.check_layout(
                os.path.join(self.run_dir, "agent", "box"), self.project, self.home
            )
        except factory_sandbox.Refused as refused:
            sandbox = refused.code
        return {"home": self.home, "sandbox": sandbox, "unix_sockets": sockets}

    def _catalog(self, wanted=()):
        if self.workspace is None:
            raise Fault("server")
        return Catalog(self.workspace, self._neutral(), wanted)

    def _neutral(self):
        """A folder of the workspace without any project configuration."""
        neutral = os.path.join(self.home, _NEUTRAL)
        if factory_sandbox.inside(neutral, self.project):
            raise Fault("sandbox", "layout")
        os.makedirs(neutral, 0o700, exist_ok=True)
        return neutral

    def _workspace_setup(self, keyed, mcp):
        with self._loading:
            if (keyed, mcp) not in self.setups:
                if self.workspace is None:
                    raise Fault("server")
                try:
                    self.setups[keyed, mcp] = factory_setup.load(
                        self.workspace,
                        self._neutral(),
                        home=self.home,
                        project=self.project,
                        keyed=keyed,
                        mcp=mcp,
                    )
                except (AttributeError, KeyError, TypeError, ValueError, OSError):
                    raise Fault("server") from None
            return self.setups[keyed, mcp]

    def _await_servers(self, agent, names):
        """Wait until the agent's MCP servers answer; return those that do not."""
        query = urlencode({"location[directory]": agent.clone})
        deadline = time.monotonic() + SERVERS_SECONDS
        states = {}
        while time.monotonic() < deadline:
            status, data = agent.request("GET", "/api/mcp?" + query)
            with contextlib.suppress(AttributeError, KeyError, TypeError, ValueError):
                if status == 200:
                    states = {
                        str(server["name"]): server["status"]["status"]
                        for server in _items(json.loads(data).get("data"))
                    }
            if all(states.get(name) not in (None, "pending") for name in names):
                break
            time.sleep(_SETTLE_POLL)
        return [
            f"MCP server {name}: it did not start"
            for name in names
            if states.get(name) != "connected"
        ]

    def op_models(self, args):
        return {"models": self._catalog().listing()}

    def op_resolve(self, args):
        """Build the routes the run needs; the keys stay here."""
        catalog = self._catalog(args["models"])
        for ref in args["models"]:
            try:
                self.routes[ref] = catalog.route(ref)
            except factory_relay.RouteError as error:
                raise Fault("model", error.code) from None
        return {}

    def op_rules(self, args):
        """The permission rules of the workspace's ``general`` subagent."""
        if self.workspace is None:
            raise Fault("server")
        neutral = self._neutral()
        deadline = time.monotonic() + _LOAD_SECONDS
        while not self.workspace.loaded(neutral):
            if time.monotonic() >= deadline:
                raise Fault("model", _LOADING)
            time.sleep(_SETTLE_POLL)
        agents = self.workspace.get("/api/agent", location=neutral).get("data")
        for agent in _items(agents):
            if agent.get("id") == "general":
                return {"rules": _items(agent.get("permissions"))[:1000]}
        return {"rules": []}

    def op_base(self, args):
        """The top-level names of one commit, for the preparation rules, and its
        symbolic links, through which configuration can be edited. ``links`` is
        None when there are too many to tell."""
        names = factory_agent._original_git(
            self.project, "ls-tree", "--name-only", "-z", args["base"], "--"
        ).split("\0")
        files = [n for n in names if _CHECKOUT_FILES.fullmatch(n)][:2000]
        if line_size(files) > LINE_ROOM // 2:  # the rules seek short names
            files = fitting(sorted(files, key=line_size), LINE_ROOM // 2)
        return {"files": files, "links": self._links(args["base"])}

    def _committed_instructions(self, commit):
        """The project's AGENTS.md as committed, or nothing."""

        def read(*arguments):
            return factory_agent._original_git(self.project, *arguments)

        if not read("ls-tree", commit, "--", "AGENTS.md").startswith("100"):
            return b""  # no file of its own: a link could name anything
        text = read("cat-file", "blob", f"{commit}:AGENTS.md")
        return text.encode("utf-8", "surrogateescape")[:_INSTRUCTIONS]

    def _links(self, commit):
        def read(*arguments):
            return factory_agent._original_git(self.project, *arguments)

        listed = read("ls-tree", "-r", "-z", "--full-tree", commit).split("\0")
        found = [e.partition("\t") for e in listed if e.startswith("120000 ")]
        if len(found) > _LINKS:
            return None
        links = [
            [path, read("cat-file", "blob", info.split()[2])] for info, _, path in found
        ]
        short = all(len(p) + len(t) <= _LINK_CHARS for p, t in links)
        return links if short and line_size(links) <= LINE_ROOM // 2 else None

    def op_setup(self, args):
        """What builders get of the workspace's setup, for the plan to list.
        They are later given the very setup listed here. ``agent`` is one in a
        checkout of the run's base, whose server says what the project's
        configuration adds."""
        keyed = _server_names(args.get("keyed", []))
        setup = self._workspace_setup(keyed, True)
        servers, left_out = list(setup.listing), list(setup.left_out)
        if "agent" in args:
            agent = self._member(args["agent"]).agent
            query = urlencode({"location[directory]": agent.clone})
            status, data = agent.request("GET", "/api/config?" + query)
            try:
                documents = json.loads(data) if status == 200 else None
            except (ValueError, RecursionError):
                documents = None
            if not isinstance(documents, list):
                raise factory_agent.AgentError("api")
            added, why, unlisted = factory_setup.project_servers(
                documents, agent.clone, setup.servers, keyed
            )
            servers += added
            left_out += why
            self.unlisted = frozenset(unlisted)
        return {"servers": servers, "left_out": [text[:300] for text in left_out]}

    # ---- agents --------------------------------------------------------------
    def _member(self, agent_id):
        with self.lock:
            member = self.members.get(agent_id)
        if member is None:
            raise Fault("engine", "no such agent")
        return member

    def op_open(self, args):
        ident = args["agent"]
        with self.lock:
            if ident in self.opening:
                raise Fault("engine", "agent exists")
            self.opening.add(ident)
        try:
            return self._open_agent(args)
        finally:
            with self.lock:
                self.opening.discard(ident)

    def _open_agent(self, args):
        """Make an agent's copy, prepare it and start its server and session.

        ``network`` true gives open network access, plus the ``services``
        (``[host, port]``) enabled for the run; ``"ask"`` gives HTTPS to the
        approved ``hosts`` and asks about others; otherwise there is none.
        ``local`` false gives no local service, also none enabled for the run.
        ``setup`` true gives the workspace's OpenCode setup, with the local MCP
        servers named in ``keyed`` allowed their environment variables, or with
        ``mcp`` false none of its MCP servers.
        """
        network = args.get("network")
        if network and network is not True and network != "ask":
            raise Fault("engine", "network")
        keyed = _server_names(args.get("keyed", []))
        if network is True:
            for service in args.get("services") or ():
                self.op_allow_service(dict(zip(("host", "port"), service)))
        ident = args["agent"]
        route, variant_entry = self.routes[args["ref"]]
        variant = args["ref"].partition("#")[2] or None
        # A round's agents have folders of their own: earlier ones can still
        # hold results.
        folder = f"{ident}-r{args['round']}" if args.get("round") else ident
        directory = os.path.join(os.path.realpath(self.root), self.run_id, folder)
        config, env, forward = {}, {}, {}
        setup = None
        # A copy loaded with agents' work: whatever the coordinator asks, nothing
        # in it configures or starts with the agent.
        written = bool(args.get("source"))
        if args.get("setup"):
            setup = self._workspace_setup(keyed, args.get("mcp") is not False)
            if written:
                own = self._committed_instructions(args["base"])
                setup = setup.apart_from_checkout(own)
        relayed = setup.relayed if setup else []
        mcp = args.get("mcp") is not False
        project_config = args.get("project_config", True) and not written
        denied = frozenset()
        if setup and project_config and mcp:
            if self.unlisted is None:  # planning reads them before any builder opens
                raise Fault("engine", "servers")
            denied = self.unlisted
        token = secrets.token_urlsafe(32)  # opens the MCP relay, not a server
        if setup:
            asks = any(rule.get("effect") == "ask" for rule in args["rules"])
            config = setup.for_agent(os.path.join(directory, "box"), token, asks=asks)
        if relayed:
            forward[factory_relay.MCP_PORT] = os.path.join(directory, "ctl", "mcp.sock")
        tools = tuple(
            tool
            for tool, key in (("note", "notes"), ("request", "requests"))
            if args.get(key)
        )
        if tools:
            mcp = dict(config.get("mcp", {}))
            mcp["servers"] = dict(mcp.get("servers", {}))
            mcp["servers"]["factory"] = {
                "type": "local",
                "command": [
                    "/usr/bin/python3",
                    "-I",
                    "-B",
                    os.path.join(directory, "box", "config", "factory_note.py"),
                    *tools,
                ],
                "codemode": False,
            }
            config["mcp"] = mcp
            forward[NOTE_PORT] = os.path.join(directory, "ctl", "note.sock")
        if network == "ask":
            proxy = f"http://127.0.0.1:{factory_agent.PROXY_PORT}"
            env["HTTPS_PROXY"] = env["https_proxy"] = proxy
            env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
            forward[factory_agent.PROXY_PORT] = os.path.join(
                directory, "ctl", "net.sock"
            )
        agent = EngineAgent(
            self.root,
            self.run_id,
            folder,
            self.project,
            route,
            home=self.home,
            network="open" if network is True else None,
            services=self.services if args.get("local", True) else (),
            public=self.host_networks.public,
            config_extra=config,
            env_extra=env,
            forward_extra=forward,
            project_config=project_config,
            # Only a reviewer, who is asked to have none, starts without a setup.
            keep_setup=args.get("project_config", True),
            variant=variant,
            variant_entry=variant_entry,
            read=setup.folders if setup else (),
            # No listed one on agents' work: it would start in that copy.
            local_servers=() if written else keyed,
            mcp=mcp,
            denied=denied,
            user_policies=setup.policies if setup else (),
            run_budget=self.budget,
        )
        limits = self._set_limits(agent)
        member = Member(ident, agent)
        member.folder = folder
        member.tools = tools
        member.attempt = args.get("attempt", 1)
        with self.lock:
            if ident in self.members:
                raise Fault("engine", "agent exists")
            self.members[ident] = member
        try:
            checkout = agent.create(args["base"])
            steps = agent.prepare(args["prepare"]) if args.get("prepare") else []
            if args.get("source"):
                factory_engine_stages.load_bundle(self, agent, args["source"])
            if setup:
                factory_setup.write(agent.box, setup, factory_agent._remove_tree)
            if tools:
                _write_note_tool(agent)
                member.listener = NoteSocket(
                    forward[NOTE_PORT], lambda value: self._tool(member, value)
                )
            if network == "ask":
                member.proxy = factory_relay.EgressProxy(
                    forward[factory_agent.PROXY_PORT],
                    args.get("hosts") or (),
                    resolve=lambda name: factory_relay.public_addresses(
                        name, self.host_networks.public
                    ),
                    decide=lambda host: self._decide(member, host),
                )
            if relayed:
                member.mcp = factory_relay.McpRelay(
                    forward[factory_relay.MCP_PORT], relayed, token
                )
            agent.start()
            left_out = []
            if setup:
                left_out = setup.left_out + self._await_servers(agent, setup.servers)
            member.session = agent.session(
                permissions=args["rules"], variant=agent.variant
            )
        except BaseException:
            self._discard(member)
            raise
        member.watcher = threading.Thread(
            target=self._watch, args=(member,), daemon=True
        )
        member.watcher.start()
        opened = {
            "commit": checkout.commit,
            "dirty": checkout.dirty,
            "limits": limits,
            "prepared": all(step.returncode == 0 for step in steps),
            "left_out": [text[:300] for text in left_out[:32]],
        }
        if agent.linked:  # ``*`` too: no grant for every edit may cover these
            opened["linked"] = list(agent.linked)
        if args.get("webfetch"):  # asked where the run wants it for a reviewer
            opened["webfetch"] = agent.webfetch()
        return opened

    def _api(self, member, method, path, body=None):
        status, data = member.agent.request(method, path, body)
        if status not in (200, 204):
            raise factory_agent.AgentError("api")
        try:
            value = json.loads(data) if data else {}
        except (ValueError, RecursionError):
            raise factory_agent.AgentError("api") from None
        if not isinstance(value, dict):
            raise factory_agent.AgentError("api")
        return value

    def _set_limits(self, agent):
        """Apply the multiplier while every model in use is local; return it."""
        if self.local_limits == 1:
            return 1
        routes = [route for route, _ in self.routes.values()]
        factor = self.local_limits if all(map(factory_relay.is_local, routes)) else 1
        agent.budget.limit(
            factory_relay.AGENT_REQUESTS, factory_relay.AGENT_TOKENS, factor
        )
        shared = self.allowance or (
            factory_relay.RUN_REQUESTS,
            factory_relay.RUN_TOKENS,
        )
        agent.run_budget.limit(*shared, factor)
        return factor

    def op_prompt(self, args):
        member = self._member(args["agent"])
        path = f"/api/session/{member.session}/prompt"
        body = {"text": args["text"], "delivery": args.get("delivery", "queue")}
        with member.lock:
            try:
                reply = self._api(member, "POST", path, body)
                message = reply["data"]["id"]
                if not isinstance(message, str):
                    raise KeyError
            except (factory_agent.AgentError, KeyError, TypeError):
                raise Fault("server", uncertain=True) from None
            member.prompts.append(message)
            return {"sent": len(member.prompts)}

    def op_permission(self, args):
        member = self._member(args["agent"])
        request = args["request"]
        if not _PERMISSION.fullmatch(request):
            raise Fault("engine")
        body = {"decision": args["decision"]}
        if args.get("message"):
            body["message"] = args["message"]
        session = member.asking.get(request, member.session)
        if not factory_agent._SESSION.fullmatch(session):
            raise Fault("engine")
        try:
            status, _ = member.agent.request(
                "POST",
                f"/api/session/{session}/permission/{request}/reply",
                body,
            )
        except factory_agent.AgentError:
            status = 0
        if status in (200, 204):
            return {"ok": True}
        with member.lock:
            member.requests = None  # report the pending list again
        if status == 404:
            return {"gone": True}
        raise Fault("server", uncertain=True)

    def op_host(self, args):
        """The user's answer about one host."""
        member = self._member(args["agent"])
        host = args["host"]
        with self.lock:
            entry = member.hosts.pop(host, None)
            if args["allow"]:
                if member.proxy is not None:
                    member.proxy.approve(host)
            else:
                member.denied.add(host)
        held = entry is not None and not entry[2]
        if entry is not None:
            entry[1] = args["allow"]
            entry[0].set()
        return {"held": held}

    def op_allow_host(self, args):
        member = self._member(args["agent"])
        if member.proxy is not None:
            member.proxy.approve(args["host"])
        return {}

    def op_install(self, args):
        """Install approved system packages into the workspace container."""
        names = factory_needs.parse("system", args.get("names"))
        if names is None:
            raise Fault("engine", "install")
        with self.installing:  # one package manager at a time
            if self.stop.is_set():
                raise Fault("engine", "stopped")
            return {"state": factory_needs.install_system(names)}

    def op_allow_service(self, args):
        """Open one local or private host and port to the run's open agents."""
        try:
            self.services.enable(args.get("host"), args.get("port"))
        except ValueError:
            raise Fault("engine", "service") from None
        return {}

    def _decide(self, member, host):
        """One question per host; a connection waits at most two minutes."""
        ask = False
        with self.lock:
            if host in member.denied or member.stopping.is_set():
                return False
            entry = member.hosts.get(host)
            if entry is None:
                if len(member.hosts) >= PENDING_HOSTS or member.asked >= ASKED_HOSTS:
                    return False
                member.asked += 1
                entry = member.hosts[host] = [threading.Event(), False, False]
                ask = True
            elif entry[2]:
                return False
        if ask:
            self._tell(member, "host", host=host)
        entry[0].wait(HOLD_SECONDS)
        with self.lock:
            expired = not entry[0].is_set() and not entry[2]
            if expired:
                entry[2] = True
        if expired:
            self._tell(member, "host-expired", host=host)
        return entry[1]

    def _tool(self, member, value):
        """``(ok, message)`` for one note or request from an agent's socket."""
        if isinstance(value, dict) and "request" in value:
            name, handle = "request", self._ask
            value = value["request"]
            sent = "Sent. The answer arrives as a message; you can go on meanwhile."
        else:
            name, handle, sent = "note", self._note, "Note recorded."
        if name not in member.tools:
            return False, f"You have no {name} tool."
        refusal = handle(member, value)
        return refusal is None, refusal or sent

    def _ask(self, member, value):
        """None when the request went to the coordinator, else why not."""
        value = value if isinstance(value, dict) else {}
        kind, reason = value.get("kind"), value.get("reason")
        names = factory_needs.parse(kind, value.get("names"))
        if names is None:
            return (
                "Use kind: python, npm, system or service; names: up to "
                f"{factory_needs.NAMES} package names (python name==1.2.3, npm "
                "name@1.2.3, system plain names) or one host:port. No paths, "
                "addresses of files or options."
            )
        if not factory_needs.valid_reason(reason):
            return (
                "Give a reason: one plain line of at most "
                f"{factory_needs.REASON_BYTES} bytes."
            )
        with self.lock:
            if (
                member.requests_made >= factory_needs.PER_AGENT
                or self.requests_made >= factory_needs.PER_RUN
            ):
                return "No more requests can be made in this run."
            member.requests_made += 1
            self.requests_made += 1
        self._tell(member, "request", kind=kind, names=list(names), reason=reason)
        return None

    def _note(self, member, value):
        """None when recorded, else why not."""
        if not isinstance(value, dict):
            return "The note was not understood."
        to, kind, text = value.get("to"), value.get("kind"), value.get("text")
        if (
            to not in _NOTE_TARGETS
            or kind not in _NOTE_KINDS
            or not isinstance(text, str)
            or not text.strip()
            or len(text.encode("utf-8", "replace")) > _NOTE_BYTES
        ):
            return (
                "Use to: coordinator, all or a task ID; kind: finding, interface, "
                "blocker or question; and at most 500 bytes of text."
            )
        if to == member.id:
            return "That note is addressed to yourself."
        with self.lock:
            if member.notes >= NOTES_PER_AGENT or self.notes >= NOTES_PER_RUN:
                return "No more notes can be sent in this run."
            member.notes += 1
            self.notes += 1
        self._tell(member, "note", to=to, kind=kind, text=text)
        return None

    def _meter(self, member):
        """Tell the coordinator what the agent has used, when that changed."""
        spend = member.agent.spend()["agent"]
        used = spend["used_requests"], spend["used_tokens"]
        if used != member.used:
            member.used = used
            self._tell(member, "update", spend=spend)

    def _watch(self, member):
        while not member.stopping.wait(POLL_SECONDS):
            self._meter(member)
            if not member.agent.alive:
                self._tell(member, "gone")
                return
            try:
                self._poll(member)
            except (
                factory_agent.AgentError,
                AttributeError,
                IndexError,
                KeyError,
                TypeError,
                ValueError,
            ):
                continue

    def _poll(self, member):
        base = f"/api/session/{member.session}"
        where = "?" + urlencode({"location[directory]": member.agent.clone})
        with member.lock:
            sent = len(member.prompts)
            # A subagent asks on its own session.
            path = "/api/permission/request" + where
            pending = self._api(member, "GET", path)["data"]
            ids = tuple(sorted(str(item["id"]) for item in pending))
            if ids != member.requests:
                member.requests = ids
                member.asking = {
                    str(item["id"]): str(item.get("sessionID")) for item in pending
                }
                self._tell(
                    member,
                    "requests",
                    requests=_questions(pending, member.session),
                )
            page = self._api(member, "GET", base + "/message?order=desc&limit=50")[
                "data"
            ]
            self._report(member, page)
            self._report_subagents(member)
            if pending or not sent or not page or page[0].get("type") != "idle":
                member.quiet = None
                return
            key = (page[0]["id"], sent)
            if key == member.reported or not all(
                p in member.seen for p in member.prompts
            ):
                return
            if self._api(member, "GET", base + "/inbox").get("data"):
                member.quiet = None
                return  # more input waits: the turn is not over
            if not self._settled(member, where, key):
                return
            member.reported = key
            if page[0]["id"] != member.ended[0]:  # a later report repeats it
                member.ended = (page[0]["id"], member.agent.take_spent())
            reply = []
            for message in page:  # newest first
                if message.get("type") == "user":
                    break
                if message.get("type") == "assistant":
                    reply[:0] = [
                        part.get("text", "")
                        for part in message.get("content") or []
                        if part.get("type") == "text"
                    ]
            self._tell(
                member,
                "idle",
                sent=sent,
                outcome=str(page[0].get("outcome")),
                reply=fitting_end("\n".join(reply)[-_REPLY_LIMIT:]),
                spent=member.ended[1],
            )

    def _settled(self, member, where, key):
        """Whether nothing of an agent still works: no session, and no command in
        the background unless it has been left running."""
        if self._api(member, "GET", "/api/session/active").get("data"):
            member.quiet, member.background = None, None
            return False  # a subagent is at work
        shells = self._api(member, "GET", "/api/shell" + where).get("data")
        if any(shell.get("status") == "running" for shell in _items(shells)):
            member.background = member.background or time.monotonic()
            if time.monotonic() - member.background < BACKGROUND_SECONDS:
                member.quiet = None
                return False
        else:
            member.background = None
        # A subagent that just ended may not have queued its report: look again.
        seen, member.quiet = member.quiet == key, key
        return seen

    def _report_subagents(self, member):
        query = f"/api/session?parentID={member.session}&limit={_SUBAGENTS}"
        for child in _items(self._api(member, "GET", query).get("data")):
            session = str(child.get("id"))
            if not factory_agent._SESSION.fullmatch(session):
                continue
            path = f"/api/session/{session}/message?order=desc&limit=20"
            self._report(member, self._api(member, "GET", path)["data"], "subagent: ")

    def _report(self, member, page, prefix=""):
        """New transcript entries and the agent's latest activity."""
        entries, latest = [], member.latest
        for position, message in enumerate(reversed(page)):
            ident, kind = message["id"], message.get("type")
            member.seen.add(ident)
            if kind == "assistant":
                finished = (message.get("time") or {}).get("completed") is not None
                finished = finished or position < len(page) - 1
                for number, part in enumerate(message.get("content") or []):
                    key = (ident, number)
                    if part.get("type") == "tool":
                        status = (part.get("state") or {}).get("status")
                        latest = prefix + _describe(part)
                        if status not in ("completed", "error") or key in member.parts:
                            continue
                        text = prefix + _describe(part)
                        entries.append({"kind": "tool", "text": text})
                    elif part.get("type") == "text" and part.get("text", "").strip():
                        latest = prefix + _first_line(part["text"])
                        if not finished or key in member.parts:
                            continue
                        text = prefix + part["text"][:8192]
                        entries.append({"kind": "reply", "text": text})
                    else:
                        continue
                    member.parts.add(key)
            elif kind == "idle" and (ident, 0) not in member.parts:
                member.parts.add((ident, 0))
                entries.append(
                    {
                        "kind": "status",
                        "text": f"{prefix}Turn {message.get('outcome')}",
                    }
                )
        if prefix:  # a subagent adds entries; the line stays the agent's own
            latest = member.latest
        if entries or latest != member.latest:
            member.latest = latest
            rest = entries[-50:]
            while True:  # in as many events as their lines need
                batch = fitting(rest) or rest[:1]
                self._tell(member, "update", latest=latest, entries=batch)
                rest = rest[len(batch) :]
                if not rest:
                    break

    def op_changes(self, args):
        member = self._member(args["agent"])
        changes = member.agent.changes()
        return {"changes": fitting(changes[:200]), "total": len(changes)}

    def _quiet(self, member):
        member.stopping.set()
        if member.watcher is not None:
            member.watcher.join(30)
        member.close_sockets()
        member.agent.stop()

    def op_finish(self, args):
        """Stop an agent; with ``collect``, keep its commits for the stages."""
        member = self._member(args["agent"])
        self._quiet(member)
        agent = member.agent
        changes = []
        with contextlib.suppress(factory_agent.AgentError):
            changes = agent.changes()
        commits = 0
        if args.get("collect"):
            result = agent.collect(commit_leftovers=True)
            with self.lock:
                self.results[member.id] = result
            commits = result.commits
        agent.cleanup(keep_result=True)
        return {
            "changes": fitting(changes[:200]),
            "total": len(changes),
            "commits": commits,
            "spend": agent.spend()["agent"],
        }

    def _discard(self, member):
        member.stopping.set()
        with contextlib.suppress(factory_agent.AgentError, OSError):
            member.agent.cancel()
        with contextlib.suppress(Exception):
            self._quiet(member)
        with contextlib.suppress(factory_agent.AgentError, OSError):
            member.agent.cleanup(keep_result=False)

    def op_discard(self, args):
        """Stop an agent and delete its folder. ``stopped`` says that both are
        confirmed; only then may that agent be opened again."""
        ident = args["agent"]
        with self.lock:
            if ident in self.opening:
                return {"stopped": False}
            member = self.members.get(ident)
        name = member.folder if member else ident
        folder = os.path.join(os.path.realpath(self.root), self.run_id, name)
        if member is None:
            return {"stopped": not os.path.lexists(folder)}
        self._discard(member)
        stopped = self._gone(member, folder)
        spend = member.agent.spend()
        if stopped:
            with self.lock:
                self.members.pop(ident, None)
                self.results.pop(ident, None)
        return {"stopped": stopped, "spend": spend}

    def _gone(self, member, folder):
        try:
            member.agent.stop()  # raises while a process of it survives
            if member.agent.state == "removed":  # finished, its result kept
                factory_agent._remove_tree(folder)
        except (factory_agent.AgentError, OSError):
            return False
        return not os.path.lexists(folder)

    # ---- the end ---------------------------------------------------------------
    def op_end(self, args):
        """The coordinator is done with this engine."""
        # A round never removes the run folder: the previous result is there.
        self.keep = bool(args["keep"]) or self.round
        stopped = self.close_agents()
        reply = {} if self.keep else self.op_remove(args)
        return {**reply, "stopped": stopped}

    def op_remove(self, args):
        """Delete a finished run's stored results and say whether they are gone.

        ``for_good``: the user removed the run, so what 2.1.338.dev0 kept of it
        goes too. Until then a rollback to that release may need it.
        """
        self.keep = False
        self.remove_results()
        gone = not os.path.lexists(self.run_dir)
        if args.get("for_good") and os.path.dirname(self.run_dir) == self.root:
            gone = factory_engine_stages.remove_old(self) and gone
        return {"removed": gone}

    def close_agents(self):
        """Stop every agent. True once every copy made for the stages, a check's
        included, is confirmed to run nothing more."""
        with self.lock:
            self.ended = True
        for writer in list(self.writers):
            writer.join()
        with self.lock:
            members = list(self.members.values())
            copies = list(self.copies)
        for member in members:
            member.stopping.set()
            member.agent.cancel()
        for agent in copies:
            agent.cancel()
        for member in members:
            if member.agent.state != "removed":
                self._discard(member)
        # Their copies are cancelled, so what is left of them ends soon.
        for writer in list(self.result_writers):
            writer.join()
        stopped = True
        for agent in copies:
            try:
                agent.cleanup(keep_result=False)
            except Exception:
                stopped = False
        return stopped

    def op_prune(self, args):
        """Remove the program folders of earlier releases that nothing uses."""
        own = os.path.dirname(os.path.realpath(__file__))
        base = os.path.dirname(self.root)
        return {"removed": prune_programs(base, own, old_home=self.old_home)}

    def remove_results(self):
        if self.run_dir and os.path.dirname(self.run_dir) == self.root:
            # A folder with processes that may still live has its own folder left.
            with contextlib.suppress(factory_agent.AgentError):
                factory_agent._remove_tree(self.run_dir)

    def shutdown(self):
        self.stop.set()
        self.close_agents()
        for installer in list(self.installs):
            installer.join()  # a package transaction is never cut off
        if self.mode == "run" and not self.keep:
            self.remove_results()

    # ---- dispatch ----------------------------------------------------------------
    def _operation(self, name):
        if name in factory_engine_stages.HANDLERS:
            handler = factory_engine_stages.HANDLERS[name]
            return lambda args: handler(self, args)
        if re.fullmatch(r"[a-z]+(-[a-z]+)*", name):
            return getattr(self, "op_" + name.replace("-", "_"), None)
        return None

    def _run(self, sequence, operation, args):
        try:
            reply = {"seq": sequence, "ok": True, "data": operation(args)}
        except Fault as fault:
            reply = _failure(sequence, fault.code, fault.detail, fault.uncertain)
        except factory_relay.RouteError as error:
            reply = _failure(sequence, "model", error.code)
        except factory_sandbox.Refused as refused:
            reply = _failure(sequence, "sandbox", refused.code)
        except factory_agent.AgentError as error:
            code = {
                "opencode": "sandbox",
                "server": "server",
                "api": "server",
                "guard": "server",
            }.get(
                error.code,
                "artifact" if error.code in ("bundle", "limit") else "engine",
            )
            detail = f"over-{error.limit}" if error.limit else error.code
            reply = _failure(sequence, code, detail)
        except Exception as error:
            factory_sandbox.note("engine", factory_sandbox.cause_of(error))
            reply = _failure(sequence, "engine", uncertain=True)
        self.send(reply)

    def dispatch(self, line):
        try:
            message = json.loads(line)
            sequence, name = message["seq"], message["op"]
            args = message.get("args") or {}
            # Read here, in order, so that it precedes what follows it.
            if "host_networks" in args:
                self.host_networks.update(args["host_networks"])
            if name in ("ping", "host-networks"):
                self.send({"seq": sequence, "ok": True, "data": {}})
                return name == "ping"  # only a ping shows the coordinator alive
            operation = self._operation(name)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            self.stop.set()
            return
        if operation is None:
            self.send(_failure(sequence, "engine", "unknown operation"))
            return
        thread = threading.Thread(
            target=self._run, args=(sequence, operation, args), daemon=True
        )
        # Under the lock ``close_agents`` sets ``ended`` with: a writer is either
        # admitted before, and waited for, or refused.
        with self.lock:
            if name == "end":
                self.ended = True
            refused = self.ended and name in _CLOSED_AT_END
            if not refused:
                if name in _WRITERS:
                    self.writers.append(thread)
                if name in _RESULT_WRITERS:
                    self.result_writers.append(thread)
                if name == "install":
                    self.installs.append(thread)
                thread.start()
        if refused:
            self.send(_failure(sequence, "engine", "ended"))


def _failure(sequence, code, detail="", uncertain=False):
    return {
        "seq": sequence,
        "ok": False,
        "error": code,
        "detail": detail,
        "uncertain": uncertain,
    }


def main(argv=None):
    sink = os.fdopen(os.dup(1), "wb")
    null = os.open(os.devnull, os.O_RDWR)
    os.dup2(null, 1)  # nothing else may write into the protocol
    engine = Engine(sink)
    for number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda *_: engine.stop.set())
    heard = [time.monotonic()]

    def read():
        source = sys.stdin.buffer
        while not engine.stop.is_set():
            line = source.readline(LINE_LIMIT + 1)
            if not line or len(line) > LINE_LIMIT:
                break
            if engine.dispatch(line) is not False:
                heard[0] = time.monotonic()
        engine.stop.set()

    engine.send({"event": "ready", "agent": None})
    threading.Thread(target=read, daemon=True).start()
    while not engine.stop.wait(1):
        if time.monotonic() - heard[0] > PING_SECONDS:
            break
    engine.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
