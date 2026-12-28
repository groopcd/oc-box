"""What of the workspace's OpenCode setup a builder's sandbox may have.

The workspace server's merged configuration is the source, and only listed
settings are taken: never providers, sign-ins or permission rules. It answers
with keys filled in, so nothing here writes configuration to a file, and what
could hold a key is left out of what an agent gets. Every remote MCP server is
reached through the engine's relay, and a local one with an environment block
only when the user listed it.
"""

import contextlib
import json
import os
import re
import shlex
import time
from dataclasses import dataclass, field, replace
from urllib.parse import urlsplit

if __package__:
    from . import factory_relay, factory_sandbox
else:
    import factory_relay
    import factory_sandbox

# Lists add up across configuration files; the other settings replace.
_LISTS = ("instructions", "plugins", "policies", "skills")
_VALUES = ("compaction", "experimental", "formatter", "lsp", "tool_output", "websearch")
_LOCAL = ("command", "environment", "timeout", "codemode", "protocol")
_REMOTE = ("timeout", "codemode", "protocol")  # its address stays with the relay
# Of a subagent's definition: only the run's model is relayed, and a request's
# own headers and body can hold keys.
_NOT_OF_AGENTS = ("model", "variant", "request")
# Of a plugin's options agents get switches, numbers and these strings only, as
# anything else could be a key whatever it is called: addresses without a user
# name or query and with a plain path, and names.
_URL_OPTIONS = ("baseURL", "url", "endpoint")
_NAME_OPTIONS = ("model", "provider", "package")
_PLAIN_PATH = re.compile(r"(?:/[a-z0-9._-]{0,24})*")
_PLAIN_NAME = re.compile(r"[\w@](?!.*//)[\w.@/:-]{0,127}", re.ASCII)
# What an option may be called to be kept and named; else its name could be a key.
_OPTION = re.compile(r"[A-Za-z_$][\w.-]{0,39}", re.ASCII)
_GONE = object()
# The experimental settings agents take: plain switches and numbers.
_EXPERIMENTAL = ("subagent_depth", "todo")
# Folders of the OpenCode configuration folder an agent may read where they are.
FOLDERS = ("agent", "agents", "command", "commands", "node_modules", "plugin")
FOLDERS += ("plugins", "skill", "skills", "tool", "tools")
_HOME_FOLDERS = (".claude/skills", ".agents/skills")
# The skill folders of a home's dotfile trees that a skill entry may name.
_SKILL_TREES = (*_HOME_FOLDERS, ".opencode/skill", ".opencode/skills")
# What OpenCode or git would load from an agent's box above its checkout.
_ABOVE_CHECKOUT = ("opencode.json", "opencode.jsonc", ".opencode", ".claude", ".agents")
_ABOVE_CHECKOUT += ("AGENTS.md", "CLAUDE.md", "home/.opencode", "home/.gitconfig")
_SCRIPTS = (".js", ".mjs", ".cjs", ".py", ".sh")
_TEXT_LIMIT = 256 * 1024
# Files of keys and sign-ins, wherever a link finds one.
_CREDENTIALS = ("auth.json", "mcp-auth.json", ".credentials.json")
_CREDENTIALS += (".netrc", ".git-credentials")
_KEYS = object()  # stands for a file that is one of those, or among them
# For a folder to list its MCP servers, which takes a moment the first time.
_LISTING_WAIT, _LISTING_POLL = 20, 0.2
# A keyless provider; without one, OpenCode asks which to use and gets no answer.
_SEARCH = {"provider": "exa"}
# What the launcher writes into a workspace for its own session, never for agents.
# Its Build plugin answers every question of the ``build`` agent, which Factory's
# agents run as.
_OWN_PLUGINS = {
    "oc-box-build-permissions": "oc-box.build-permissions",
    "oc-box-build-permissions.js": "oc-box.build-permissions",
    "oc-box-ui-state": "oc-box.ui-state",
}
_OWN_RULES = [{"action": "*", "resource": "*", "effect": "allow"}]
# The user may have a skill of the guide's name, so the guide is told by its text.
_GUIDE, _GUIDE_TEXT = "oc-box-guide", b"the launcher that runs this OpenCode container"
_LAUNCH_PROFILE = "oc-box-profile.json"
_RULE = ("action", "resource", "effect")
# Its note about the container, one paragraph after a heading, is untrue there.
_LAUNCH_NOTE = re.compile(
    rb"\n*^# oc-box environment for this launch\n[^\n]*\n?", re.MULTILINE
)
_UNUSABLE = frozenset({"failed", "needs_auth", "needs_client_registration", "disabled"})
_UNLISTED = (
    "local servers are used only when you list them; allow it with: "
    "oc-box factory tool-keys --allow {}"
)
# Stand for an agent's box and its relay token until the configuration is made
# for one agent.
_BOX = "@OC_BOX_AGENT@"
_TOKEN = "@OC_BOX_RELAY@"
# Skill entries that name the same thing whatever folder OpenCode starts in.
_ANCHORED = (_BOX, "/", "~/", "http://", "https://")


@dataclass
class Setup:
    config: dict = field(default_factory=dict)
    # Folders bound read only, and links to them: {path below the box: folder}.
    folders: list = field(default_factory=list)
    links: dict = field(default_factory=dict)
    files: dict = field(default_factory=dict)  # {path below the box: bytes}
    servers: list = field(default_factory=list)
    listing: list = field(default_factory=list)  # what a plan shows of ``servers``
    policies: list = field(default_factory=list)  # that outrank the project's
    left_out: list = field(default_factory=list)
    # ``factory_relay.McpServer`` of each server reached through the relay, by the
    # number in its address. They hold keys and never enter a box.
    relayed: list = field(default_factory=list, repr=False)

    def apart_from_checkout(self, instructions=b""):
        """This setup for a checkout that holds other agents' work, which reads no
        configuration there: nothing may start in it or be read from it either.
        A local server starts there, formatters and language servers take its
        programs and settings, and a relative skill folder is one of its own.
        ``instructions``, the user's committed ones, join the agent's."""
        servers = self.config.get("mcp", {}).get("servers", {})
        remote = {n: s for n, s in servers.items() if s.get("type") == "remote"}
        local = [name for name in servers if name not in remote]
        config = {**self.config, "formatter": False, "lsp": False}
        if servers:
            config["mcp"] = {"servers": remote}
        if "skills" in config:
            skills = [s for s in config["skills"] if s.startswith(_ANCHORED)]
            config["skills"] = skills
        files, path = self.files, "config/opencode/AGENTS.md"
        if instructions:
            text = b"\n\n".join(filter(None, (files.get(path), instructions)))
            files = {**files, path: text}
        why = "local servers do not run on other agents' work"
        return replace(
            self,
            config=config,
            files=files,
            servers=[name for name in self.servers if name not in local],
            left_out=[*self.left_out, *(f"MCP server {n}: {why}" for n in local)],
        )

    def for_agent(self, box, token="", *, asks=False):
        """``config`` with its paths in one agent's box and its relay token.
        ``asks`` says that the agent's session asks the user."""
        text = json.dumps(self.config)
        for placeholder, value in ((_BOX, box), (_TOKEN, token)):
            text = text.replace(placeholder, json.dumps(value)[1:-1])
        config = json.loads(text)
        if asks:
            # Unasked, both would run code from the project's configuration of
            # them, as after an edit of a prettier.config.js.
            config["formatter"] = config["lsp"] = False
        return config


def _real_folder(path):
    return os.path.realpath(path) == path and os.path.isdir(path)


def _read(path):
    """A small plain file, or None."""
    if not os.path.isfile(path):  # opening a pipe would wait for its writer
        return None
    try:
        with open(path, "rb") as handle:
            data = handle.read(_TEXT_LIMIT + 1)
    except OSError:
        return None
    return data if len(data) <= _TEXT_LIMIT else None


def _instructions(path):
    """An instruction file without the launcher's note, or None."""
    data = _read(path)
    return None if data is None else _LAUNCH_NOTE.sub(b"\n", data)


def _merged(documents):
    """Listed settings of the workspace's configuration files, in their order."""
    result = {name: [] for name in _LISTS}
    agents, servers = {}, {}
    for document in documents:
        info = document.get("info")
        if not isinstance(info, dict):
            continue
        path = document.get("path")
        base = os.path.dirname(path) if isinstance(path, str) and path else None
        for name in _LISTS:
            values = info.get(name)
            if isinstance(values, list):
                result[name] += [(value, base) for value in values]
        for name in _VALUES:
            if name in info:
                result[name] = info[name]
        for name, value in (info.get("agents") or {}).items():
            if isinstance(value, dict):
                agents[name] = {**agents.get(name, {}), **value}
        mcp = info.get("mcp")
        listed = mcp.get("servers") if isinstance(mcp, dict) else None
        for name, value in (listed or {}).items():
            if isinstance(value, dict):
                servers[name] = {**servers.get(name, {}), **value}
    return result, agents, servers


def _keyed_url(value):
    """Whether ``value`` is a URL with a user name or a query, as keys are given."""
    if not isinstance(value, str) or "://" not in value or value.startswith("file://"):
        return False
    try:
        url = urlsplit(value)
    except ValueError:
        return True
    return "@" in url.netloc or bool(url.query)


def _plain_url(value):
    try:
        url = urlsplit(value)
    except ValueError:
        return False
    if url.scheme not in ("http", "https") or "@" in url.netloc:
        return False
    return not (url.query or url.fragment) and bool(_PLAIN_PATH.fullmatch(url.path))


def _public_option(value, key, name, dropped):
    """What agents may have of the option ``key``, or ``_GONE``. The full names of
    what is left out, below ``name``, are added to ``dropped``."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if key in _URL_OPTIONS and _plain_url(value):
            return value
        if key in _NAME_OPTIONS and _PLAIN_NAME.fullmatch(value):
            return value
    elif isinstance(value, list):
        items = [_public_option(item, key, name, dropped) for item in value]
        return [item for item in items if item is not _GONE]
    elif isinstance(value, dict):
        kept = {}
        for inner, item in value.items():
            plain = _OPTION.fullmatch(inner)
            label = ".".join(filter(None, (name, inner if plain else "\u2026")))
            if not plain:
                dropped.append(label)
                continue
            result = _public_option(item, inner, label, dropped)
            if result is not _GONE:
                kept[inner] = result
        return kept
    if (name or "options") not in dropped:
        dropped.append(name or "options")
    return _GONE


def _copied_values(merged, left_out):
    """The settings that are copied, without what could hold a key."""
    config = {name: merged[name] for name in _VALUES if name in merged}
    # Only who searches: anything else there could be its key.
    search = config.get("websearch")
    if search is not False:
        provider = search.get("provider") if isinstance(search, dict) else None
        config["websearch"] = (
            {"provider": provider} if isinstance(provider, str) else dict(_SEARCH)
        )
    for name in ("formatter", "lsp"):
        # Custom entries have commands and variables; only on or off is taken.
        if not isinstance(config.get(name, False), bool):
            del config[name]
            left_out.append(f"custom {name} settings: they can hold keys")
    experimental = config.pop("experimental", None)
    if isinstance(experimental, dict):
        kept = {
            name: experimental[name]
            for name in _EXPERIMENTAL
            if isinstance(experimental.get(name), int)  # or a bool
        }
        if kept:
            config["experimental"] = kept
    return config


class _Builder:
    def __init__(self, directory, home, project, signed_in, keyed):
        self.directory, self.home, self.project = directory, home, project
        self.signed_in, self.keyed = signed_in, keyed
        self.setup = Setup()
        self.removed = set()  # IDs of the launcher's plugins found here

    def _overlaps_project(self, path):
        return os.path.commonpath([path, self.project]) in (path, self.project)

    def folder(self, path):
        if _real_folder(path) and not self._overlaps_project(path):
            if path not in self.setup.folders:
                self.setup.folders.append(path)
            return True
        return False

    def skill_folder(self, path):
        """Whether ``path``, below the home, is for skills and nothing private: a
        known skill folder, or one outside every dotfile tree that is so named,
        holds a skill or holds only folders of one each."""
        relative = os.path.relpath(path, self.home)
        if any(os.path.commonpath([relative, t]) == t for t in _SKILL_TREES):
            return True
        parts = relative.split(os.sep)
        if any(part.startswith(".") for part in parts):  # also the home itself
            return False

        def skill(folder):
            return os.path.isfile(os.path.join(folder, "SKILL.md"))

        if parts[-1] in ("skill", "skills") or skill(path):
            return True
        try:
            with os.scandir(path) as entries:
                inner = [
                    e.path for e in entries if e.is_dir() and e.name[:1] != "."
                ]
        except OSError:
            return False
        return bool(inner) and all(map(skill, inner))

    def skills_of(self, path):
        """Let the agent read the skills in ``path``. Outside the known skill
        folders it can hold anything else too, so only each skill's own folder."""
        relative = os.path.relpath(path, self.home)
        if any(os.path.commonpath([relative, t]) == t for t in _SKILL_TREES):
            return self.folder(path)
        if not _real_folder(path) or self._overlaps_project(path):
            return False
        for folder, names, files in os.walk(path):
            if "SKILL.md" in files:
                self.folder(folder)
                names.clear()
            else:
                names[:] = sorted(name for name in names if name[:1] != ".")
        return True

    def inside(self, value, base):
        """``value`` as a path below the configuration folder, or None."""
        if value.startswith("file://"):
            value = value[len("file://") :]
        if value.startswith("~/"):
            value = os.path.join(self.home, value[2:])
        elif value.startswith(("./", "../")):
            value = os.path.join(base or self.directory, value)
        if not os.path.isabs(value):
            return None
        value = os.path.normpath(value)
        if os.path.commonpath([value, self.directory]) != self.directory:
            return None
        return os.path.relpath(value, self.directory)

    def hidden(self, word):
        """Whether ``word`` is a path in the home that no agent can read."""
        if not os.path.isabs(word):
            return False
        path = os.path.normpath(word)
        if os.path.commonpath([path, self.home]) != self.home:
            return False
        readable = self.setup.folders
        return not any(os.path.commonpath([path, f]) == f for f in readable)

    def moved(self, relative):
        return f"{_BOX}/config/opencode/{relative}"

    def is_path(self, value):
        return value.startswith(("/", "~/", "./", "../", "file://"))

    def own(self, folder, entry):
        """Whether the launcher wrote ``folder/entry`` of the configuration."""
        if folder in ("plugin", "plugins") and entry in _OWN_PLUGINS:
            self.removed.add(_OWN_PLUGINS[entry])
            return True
        if folder not in ("skill", "skills") or entry != _GUIDE:
            return False
        text = _read(os.path.join(self.directory, folder, entry, "SKILL.md"))
        return text is not None and _GUIDE_TEXT in text

    def folders_of_the_configuration(self):
        for name in FOLDERS:
            path = os.path.join(self.directory, name)
            if not self.folder(path):
                continue
            entries = sorted(os.listdir(path))
            kept = [entry for entry in entries if not self.own(name, entry)]
            if kept == entries:
                self.setup.links[f"config/opencode/{name}"] = path
                continue
            for entry in kept:  # one by one, without the launcher's own
                relative = f"config/opencode/{name}/{entry}"
                self.setup.links[relative] = os.path.join(path, entry)
        for name in _HOME_FOLDERS:
            path = os.path.join(self.home, name)
            if self.folder(path):
                self.setup.links[f"home/{name}"] = path
        path = os.path.join(self.directory, "AGENTS.md")
        text = self.shared(path, _instructions)
        if text is _KEYS:
            self.setup.left_out.append("AGENTS.md: it leads to keys or sign-ins")
        elif text is not None and text.strip():
            self.setup.files["config/opencode/AGENTS.md"] = text

    def private(self, target):
        """Whether the file at ``target`` holds keys or sign-ins or is OpenCode's
        own data, which must never be copied."""
        private = [os.path.join(self.home, p) for p in factory_sandbox.PRIVATE_HOME]
        if data := os.environ.get("XDG_DATA_HOME"):
            private.append(os.path.join(data, "opencode"))
        return os.path.basename(target) in _CREDENTIALS or any(
            os.path.commonpath([target, folder]) == folder
            for folder in map(os.path.realpath, private)
        )

    def shared(self, path, read=None):
        """What ``read`` gives of the file that ``path`` leads to, None when there
        is none to copy, or ``_KEYS``. Links are followed once: the open file is
        judged by the kernel's own path for it, and that file is then read."""
        try:
            pinned = os.open(path, os.O_PATH)
        except OSError:
            return None
        try:
            opened = f"/proc/self/fd/{pinned}"
            target = os.readlink(opened)
            # A removed or replaced file has no name left to judge it by.
            if not (os.fstat(pinned).st_nlink and os.path.isabs(target)):
                return None
            return _KEYS if self.private(target) else (read or _read)(opened)
        finally:
            os.close(pinned)

    def plugin(self, entry, base):
        """One plugin entry for the agent, or None when it cannot have it."""
        package = entry.get("package") if isinstance(entry, dict) else entry
        if not isinstance(package, str):
            return None
        if _keyed_url(package):
            self.setup.left_out.append("a plugin: its address can hold a key")
            return None
        if isinstance(entry, dict):
            dropped, public = [], {"package": package}
            if "options" in entry:
                options = _public_option(entry["options"], "", "", dropped)
                if options is not _GONE:
                    public["options"] = options
            if dropped:
                names = ", ".join(dropped[:8]) + ", \u2026" * (len(dropped) > 8)
                self.setup.left_out.append(
                    f"plugin {os.path.basename(package)}: options left out, "
                    f"as they can hold keys: {names}"
                )
            entry = public
        if not self.is_path(package):
            return entry  # a package name, or an entry that turns one off
        relative = self.inside(package, base)
        if relative is not None and self.own(*os.path.split(relative)):
            return None
        if relative is None or relative.split(os.sep)[0] not in FOLDERS:
            self.setup.left_out.append(
                f"plugin {os.path.basename(package)}: outside the plugin folders"
            )
            return None
        moved = self.moved(relative)
        return {**entry, "package": moved} if isinstance(entry, dict) else moved

    def instruction(self, value, base, number):
        if not isinstance(value, str):
            return None
        if _keyed_url(value):
            self.setup.left_out.append("an instruction address: it can hold a key")
            return None
        if value.startswith(("http://", "https://")):
            return value
        # A relative name too must stay below the configuration folder.
        named = value if self.is_path(value) else os.path.join(self.directory, value)
        relative = self.inside(named, base)
        data = None
        if relative is not None:
            path = os.path.join(self.directory, relative)
            data = self.shared(path, _instructions)
            if data is _KEYS:
                why = "an instruction file: it leads to keys or sign-ins"
                self.setup.left_out.append(why)
                return None
        if data is not None and not data.strip():
            return None
        if data is None:
            # A pattern or a name the agent's own project folders are asked for.
            return None if self.is_path(value) or relative is None else value
        name = f"instructions-{number}-{os.path.basename(relative)}"
        self.setup.files[f"config/opencode/{name}"] = data
        return self.moved(name)

    def skill(self, value, base):
        if _keyed_url(value):
            self.setup.left_out.append("a skill address: it can hold a key")
            return None
        if not isinstance(value, str) or not self.is_path(value):
            return value if isinstance(value, str) else None
        relative = self.inside(value, base)
        if relative is not None:
            return (
                self.moved(relative) if relative.split(os.sep)[0] in FOLDERS else None
            )
        path = os.path.join(self.home, value[2:]) if value.startswith("~/") else value
        if os.path.isabs(path):
            path = os.path.normpath(path)
            if os.path.commonpath([path, self.home]) == self.home:
                if _real_folder(path) and not self.skill_folder(path):
                    self.setup.left_out.append(
                        f"a skill folder ({os.path.basename(path)}): "
                        "only folders of skills are shared"
                    )
                    return None
                return path if self.skills_of(path) else None
        return value if value.startswith(("./", "../")) else None

    def remote(self, name, server):
        """A remote server, always through the relay: any part of its address
        can hold a key."""
        url = server.get("url")
        if not isinstance(url, str):
            return "it has no address"
        if server.get("identity") or name in self.signed_in:
            return "it uses a sign-in that agents cannot use"
        try:
            relayed = factory_relay.McpServer(
                url, server.get("headers") or {}, server.get("codemode") is not False
            )
        except factory_relay.Refusal as refusal:
            return str(refusal)
        kept = {key: server[key] for key in _REMOTE if key in server}
        kept["url"] = (
            f"http://127.0.0.1:{factory_relay.MCP_PORT}"
            f"/{factory_relay.MCP_ROUTE}/{len(self.setup.relayed)}"
        )
        kept["headers"] = {"Authorization": f"Bearer {_TOKEN}"}
        self.setup.relayed.append(relayed)
        return {"type": "remote", **kept, "oauth": False}

    def server(self, name, server, status):
        """One MCP server as the agent starts it, or why it is left out."""
        if server.get("disabled") is True or server.get("enabled") is False:
            return None
        if name == "factory":
            return "Factory's own tool has that name"
        if status in _UNUSABLE:
            return "it does not run in the workspace"
        if server.get("type") == "remote":
            return self.remote(name, server)
        command = server.get("command")
        if not (isinstance(command, list) and command):
            return "it has no command"
        # Before its files are copied. Its environment and command line can hold
        # keys, so the user names every local server agents get.
        if name not in self.keyed:
            return _UNLISTED.format(shlex.quote(name))
        kept = {key: server[key] for key in _LOCAL if key in server}
        words = []
        for number, word in enumerate(command):
            if not isinstance(word, str):
                return "it has no command"
            relative = self.inside(word, None) if self.is_path(word) else None
            if relative is not None and relative.split(os.sep)[0] not in FOLDERS:
                data = self.shared(os.path.join(self.directory, relative))
                if data in (None, _KEYS) or not relative.endswith(_SCRIPTS):
                    return "it uses a file agents cannot see"
                moved = f"server-{len(self.setup.servers)}-{number}-"
                moved += os.path.basename(relative)
                self.setup.files[f"config/opencode/{moved}"] = data
                word = self.moved(moved)
            elif relative is not None:
                word = self.moved(relative)
            elif self.hidden(word):
                return "it uses a file agents cannot see"
            words.append(word)
        return {"type": "local", **kept, "command": words}


def _listing(name, server, project=False):
    """What a plan shows of one server: never a value, argument or address.
    ``project`` says that the checkout's configuration defines it."""
    listed = {"name": name, "type": "remote", "program": "", "variables": []}
    listed["project"] = project
    if server.get("type") == "remote":
        return listed
    command, variables = server.get("command"), server.get("environment")
    word = command[0] if isinstance(command, list) and command else ""
    listed["type"] = "local"
    listed["program"] = os.path.basename(word) if isinstance(word, str) else ""
    if isinstance(variables, dict):
        listed["variables"] = sorted(variables)
    return listed


def project_servers(documents, checkout, given, keyed):
    """What the checkout's configuration adds to the servers ``given`` by name:
    (what a plan lists, why the others are left out, their names). ``documents``
    are what an OpenCode server in the checkout reports, and as there a later one
    replaces a server of the same name."""
    servers = {}
    for document in documents:
        path = document.get("path") if isinstance(document, dict) else None
        if not (isinstance(path, str) and path.startswith(checkout + os.sep)):
            continue
        with contextlib.suppress(AttributeError, KeyError, TypeError, ValueError):
            servers.update(document["info"]["mcp"].get("servers") or {})
    listing, left_out, unlisted = [], [], []
    for name, server in servers.items():
        # OpenCode starts a server with "enabled": false; only this turns it off.
        if not isinstance(server, dict) or server.get("disabled") is True:
            continue
        if name == "factory" or name in given:  # Factory's takes its place
            continue
        if server.get("type") == "remote" or name in keyed:
            listing.append(_listing(name, server, True))
        else:
            unlisted.append(name)
            left_out.append(
                f"MCP server {name}: the project's config defines it; "
                + _UNLISTED.format(shlex.quote(name))
            )
    return listing, left_out, unlisted


def _within(path, top):
    return os.path.commonpath([path, top]) == top


def outranking_policies(documents, directory, project):
    """The policies that outrank the project's in the workspace, from what its
    server reports for the project: those of every document but the project's
    own, so the user's, those of folders above the project and of the system,
    and an organization's, which has no path. The launcher's inline content has
    none either and sets no policy. OpenCode takes the last match, and of two
    documents the earlier one counts, so the later come first here."""
    rules = []
    for document in reversed(documents):
        path = document.get("path") if isinstance(document, dict) else None
        if isinstance(path, str) and path:
            path = os.path.normpath(path)
            if path == os.path.join(directory, _LAUNCH_PROFILE):
                continue
            if _within(path, project) and not _within(path, directory):
                continue
        with contextlib.suppress(AttributeError, KeyError, TypeError):
            rules += [
                {key: item[key] for key in _RULE}
                for item in document["info"]["policies"]
                if all(isinstance(item[key], str) for key in _RULE)
            ]
    return rules


def build(
    documents,
    statuses,
    *,
    directory,
    home,
    project,
    signed_in=(),
    keyed=(),
    mcp=True,
    seen=(),
):
    """A ``Setup`` from the server's configuration files and MCP statuses.

    ``signed_in`` names the MCP servers with a stored sign-in, ``keyed`` the local
    ones the user allows their environment variables. With ``mcp`` false there is
    no server, nor its script or key. ``seen`` are the configuration documents
    the server reports for the project.
    """
    builder = _Builder(
        os.path.realpath(directory),
        os.path.realpath(home),
        os.path.realpath(project),
        frozenset(signed_in),
        frozenset(keyed),
    )
    builder.folders_of_the_configuration()
    merged, agents, servers = _merged(documents)
    setup = builder.setup
    setup.policies = outranking_policies(
        seen, os.path.normpath(directory), os.path.normpath(project)
    )
    config = _copied_values(merged, setup.left_out)
    plugins = [builder.plugin(value, base) for value, base in merged["plugins"]]
    # Also by ID: a configuration of the project could still name their files.
    plugins += [f"-{ident}" for ident in sorted(builder.removed)]
    instructions = [
        builder.instruction(value, base, number)
        for number, (value, base) in enumerate(merged["instructions"])
    ]
    skills = [builder.skill(value, base) for value, base in merged["skills"]]
    policies = [value for value, _ in merged["policies"]]
    for name, values in (
        ("plugins", plugins),
        ("instructions", instructions),
        ("skills", skills),
        ("policies", policies),
    ):
        kept = []
        for value in values:
            if value is not None and value not in kept:
                kept.append(value)
        if kept:
            config[name] = kept
    if agents:
        config["agents"] = {
            name: {k: v for k, v in value.items() if k not in _NOT_OF_AGENTS}
            for name, value in agents.items()
        }
        # The launcher's override for the workspace's own session.
        build_agent = config["agents"].get("build", {})
        if build_agent.get("permissions") == _OWN_RULES:
            del build_agent["permissions"]
    listed = {}
    for name, server in servers.items() if mcp else ():
        result = builder.server(name, server, statuses.get(name))
        if isinstance(result, str):
            setup.left_out.append(f"MCP server {name}: {result}")
        elif result is not None:
            listed[name] = result
            setup.servers.append(name)
            setup.listing.append(_listing(name, server))
    if listed:
        config["mcp"] = {"servers": listed}
    setup.config = config
    return setup


def _signed_in(workspace, neutral, documents):
    """The remote MCP servers that use a stored sign-in.

    No credential is read: the list of integrations names only the types of their
    connections.
    """
    names = {
        name
        for name, server in _merged(documents)[2].items()
        if server.get("type") == "remote"
        and server.get("oauth") is not False
        and server.get("disabled") is not True
        and server.get("enabled") is not False
    }
    deadline = time.monotonic() + _LISTING_WAIT
    while names:
        late = time.monotonic() >= deadline
        with contextlib.suppress(AttributeError, KeyError, TypeError):
            servers = workspace.get("/api/mcp", location=neutral)["data"]
            listed = {s["name"]: s.get("integrationID") for s in servers}
            known = workspace.get("/api/integration", location=neutral)["data"]
            types = {i["id"]: {c["type"] for c in i["connections"]} for i in known}
            complete = names <= listed.keys() and all(
                listed[name] in types for name in names if listed[name]
            )
            if complete or late:
                return {
                    n for n in names if "credential" in types.get(listed.get(n), ())
                }
        if late:
            break
        time.sleep(_LISTING_POLL)
    return set()


def load(workspace, neutral, *, home, project, keyed=(), mcp=True):
    """The setup, as the workspace server reports it for a folder of its own."""
    documents = workspace.get("/api/config", location=neutral, kind=list)
    documents = [d for d in documents if isinstance(d, dict)]
    # For the policies only: with the folders above the project that rank over it.
    seen = workspace.get("/api/config", location=True, kind=list)
    statuses, signed_in = {}, set()
    if mcp:
        with contextlib.suppress(AttributeError, KeyError, TypeError):
            for server in workspace.get("/api/mcp", location=True)["data"]:
                statuses[server["name"]] = server["status"]["status"]
        signed_in = _signed_in(workspace, neutral, documents)
    return build(
        documents,
        statuses,
        directory=os.path.join(home, ".config", "opencode"),
        home=home,
        project=project,
        signed_in=signed_in,
        keyed=keyed,
        mcp=mcp,
        seen=seen,
    )


def write(box, setup, remove_tree):
    """Put the setup into an agent's box, after whatever ran there before.

    ``remove_tree`` empties the folders OpenCode loads things from, so nothing a
    dependency installation left in them is loaded with the agent's keys. Call
    it only while nothing runs in the box.
    """
    # What ran in the box could have put a link where a folder was, and removing
    # something below that link would remove the user's own files.
    for name in ("home", "cache"):
        parent = os.path.join(box, name)
        if os.path.islink(parent) or not os.path.isdir(parent):
            remove_tree(parent)
            os.mkdir(parent, 0o700)
    for name in ("home/.claude", "home/.agents", "cache/opencode", *_ABOVE_CHECKOUT):
        remove_tree(os.path.join(box, name))
    for name in ("config", "data", "state"):
        remove_tree(os.path.join(box, name))
        os.mkdir(os.path.join(box, name), 0o700)
    for relative in (*setup.links, *setup.files):
        *folders, name = relative.split("/")
        descriptor = os.open(box, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for folder in folders:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(folder, 0o700, dir_fd=descriptor)
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                inner = os.open(folder, flags, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = inner
            if relative in setup.links:
                os.symlink(setup.links[relative], name, dir_fd=descriptor)
            else:
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                opened = os.open(name, flags, 0o600, dir_fd=descriptor)
                with os.fdopen(opened, "wb") as handle:
                    handle.write(setup.files[relative])
        finally:
            os.close(descriptor)
