"""What of the workspace's OpenCode setup a builder's sandbox may have.

The workspace server's merged configuration is the source, and only listed
settings are taken: never providers, sign-ins or permission rules. It answers
with keys filled in, so nothing here writes configuration to a file.
"""

import contextlib
import json
import os
from dataclasses import dataclass, field

# Lists add up across configuration files; the other settings replace.
_LISTS = ("instructions", "plugins", "policies", "skills")
_VALUES = ("compaction", "experimental", "formatter", "lsp", "tool_output", "websearch")
_LOCAL = ("command", "environment", "timeout", "codemode")
_REMOTE = ("url", "timeout", "codemode")
# Folders of the OpenCode configuration folder an agent may read where they are.
FOLDERS = ("agent", "agents", "command", "commands", "node_modules", "plugin")
FOLDERS += ("plugins", "skill", "skills", "tool", "tools")
_HOME_FOLDERS = (".claude/skills", ".agents/skills")
_SCRIPTS = (".js", ".mjs", ".cjs", ".py", ".sh")
_TEXT_LIMIT = 256 * 1024
# A keyless provider; without one, OpenCode asks which to use and gets no answer.
_SEARCH = {"provider": "exa"}
_UNUSABLE = frozenset({"failed", "needs_auth", "needs_client_registration", "disabled"})
# Stands for an agent's box until the configuration is made for one agent.
_BOX = "@OC_BOX_AGENT@"


@dataclass
class Setup:
    config: dict = field(default_factory=dict)
    # Folders bound read only, and links to them: {path below the box: folder}.
    folders: list = field(default_factory=list)
    links: dict = field(default_factory=dict)
    files: dict = field(default_factory=dict)  # {path below the box: bytes}
    servers: list = field(default_factory=list)
    left_out: list = field(default_factory=list)

    def for_agent(self, box):
        """``config`` with its paths in one agent's box."""
        quoted = json.dumps(box)[1:-1]
        return json.loads(json.dumps(self.config).replace(_BOX, quoted))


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


class _Builder:
    def __init__(self, directory, home, project):
        self.directory, self.home, self.project = directory, home, project
        self.setup = Setup()

    def _overlaps_project(self, path):
        return os.path.commonpath([path, self.project]) in (path, self.project)

    def folder(self, path):
        if _real_folder(path) and not self._overlaps_project(path):
            if path not in self.setup.folders:
                self.setup.folders.append(path)
            return True
        return False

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

    def folders_of_the_configuration(self):
        for name in FOLDERS:
            path = os.path.join(self.directory, name)
            if self.folder(path):
                self.setup.links[f"config/opencode/{name}"] = path
        for name in _HOME_FOLDERS:
            path = os.path.join(self.home, name)
            if self.folder(path):
                self.setup.links[f"home/{name}"] = path
        text = _read(os.path.join(self.directory, "AGENTS.md"))
        if text is not None:
            self.setup.files["config/opencode/AGENTS.md"] = text

    def plugin(self, entry, base):
        """One plugin entry for the agent, or None when it cannot have it."""
        package = entry.get("package") if isinstance(entry, dict) else entry
        if not isinstance(package, str):
            return None
        if not self.is_path(package):
            return entry  # a package name, or an entry that turns one off
        relative = self.inside(package, base)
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
        if value.startswith(("http://", "https://")):
            return value
        relative = self.inside(value, base) if self.is_path(value) else value
        data = None
        if relative is not None:
            data = _read(os.path.join(self.directory, relative))
        if data is None:
            # A pattern or a name the agent's own project folders are asked for.
            return value if not self.is_path(value) else None
        name = f"instructions-{number}-{os.path.basename(relative)}"
        self.setup.files[f"config/opencode/{name}"] = data
        return self.moved(name)

    def skill(self, value, base):
        if not isinstance(value, str) or not self.is_path(value):
            return value if isinstance(value, str) else None
        relative = self.inside(value, base)
        if relative is not None:
            return (
                self.moved(relative) if relative.split(os.sep)[0] in FOLDERS else None
            )
        path = os.path.expanduser(value) if value.startswith("~/") else value
        if os.path.isabs(path):
            path = os.path.normpath(path)
            if os.path.commonpath([path, self.home]) == self.home:
                return path if self.folder(path) else None
        return value if value.startswith(("./", "../")) else None

    def server(self, name, server, status):
        """One MCP server as the agent starts it, or why it is left out."""
        if server.get("disabled") is True or server.get("enabled") is False:
            return None
        if status in _UNUSABLE:
            return "it does not run in the workspace"
        if server.get("type") == "remote":
            if server.get("headers"):
                return "it sends keys in headers"
            if not isinstance(server.get("url"), str):
                return "it has no address"
            kept = {key: server[key] for key in _REMOTE if key in server}
            return {"type": "remote", **kept, "oauth": False}
        command = server.get("command")
        if not (isinstance(command, list) and command):
            return "it has no command"
        kept = {key: server[key] for key in _LOCAL if key in server}
        words = []
        for number, word in enumerate(command):
            if not isinstance(word, str):
                return "it has no command"
            relative = self.inside(word, None) if self.is_path(word) else None
            if relative is not None and relative.split(os.sep)[0] not in FOLDERS:
                data = _read(os.path.join(self.directory, relative))
                if data is None or not relative.endswith(_SCRIPTS):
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


def build(documents, statuses, *, directory, home, project):
    """A ``Setup`` from the server's configuration files and MCP statuses."""
    builder = _Builder(
        os.path.realpath(directory), os.path.realpath(home), os.path.realpath(project)
    )
    builder.folders_of_the_configuration()
    merged, agents, servers = _merged(documents)
    setup = builder.setup
    config = {name: merged[name] for name in _VALUES if name in merged}
    config.setdefault("websearch", dict(_SEARCH))
    plugins = [builder.plugin(value, base) for value, base in merged["plugins"]]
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
        # Only the run's model is relayed: subagents use it too.
        config["agents"] = {
            name: {k: v for k, v in value.items() if k not in ("model", "variant")}
            for name, value in agents.items()
        }
    listed = {}
    for name, server in servers.items():
        result = builder.server(name, server, statuses.get(name))
        if isinstance(result, str):
            setup.left_out.append(f"MCP server {name}: {result}")
        elif result is not None:
            listed[name] = result
            setup.servers.append(name)
    if listed:
        config["mcp"] = {"servers": listed}
    setup.config = config
    return setup


def load(workspace, neutral, *, home, project):
    """The setup, as the workspace server reports it for a folder of its own."""
    documents = workspace.get("/api/config", location=neutral, kind=list)
    documents = [d for d in documents if isinstance(d, dict)]
    statuses = {}
    with contextlib.suppress(AttributeError, KeyError, TypeError):
        for server in workspace.get("/api/mcp", location=True)["data"]:
            statuses[server["name"]] = server["status"]["status"]
    directory = os.path.join(home, ".config", "opencode")
    return build(documents, statuses, directory=directory, home=home, project=project)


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
    for name in ("home/.claude", "home/.agents", "cache/opencode"):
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
