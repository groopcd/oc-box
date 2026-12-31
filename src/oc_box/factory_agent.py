"""Run one Factory agent in its sandbox, from private copy to result bundle.

Runs inside the workspace container, outside the sandbox. Host-side Git only
reads the user's own checkout. Everything that touches the agent's folder runs
inside the sandbox. One owner per ``Agent``; it is not thread-safe.
"""

import base64
import contextlib
import copy
import errno
import http.client
import json
import os
import re
import secrets
import select
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import NamedTuple
from urllib.parse import urlencode

if __package__:
    from . import factory_relay, factory_result, factory_sandbox
else:
    import factory_relay
    import factory_result
    import factory_sandbox


OPENCODE = "/opt/oc-box/runtime/bin/opencode"
# Ports on the private loopback of each sandbox.
MODEL_PORT, PROXY_PORT, SERVER_PORT = 47811, 47812, 47813
_GIT = "/usr/bin/git"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_OBJECT = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
_SESSION = re.compile(r"ses_[A-Za-z0-9]{1,64}")
_BUNDLE_LIMIT = 256 * 1024 * 1024
_REVIEW_LIMIT = 32 * 1024 * 1024
_REPLY_LIMIT = 8 * 1024 * 1024
_EXPORT_LIMIT = 64 * 1024 * 1024
_OUTPUT_LIMIT = 64 * 1024
_CHANGES_LIMIT = 4 * 1024 * 1024
_TAG_LIMIT = 5000
# Settings that keep an agent inside its sandbox; extras may not replace them.
_OWN_CONFIG = frozenset({"update", "model", "providers", "shell"})
_OWN_ENV = frozenset({"HOME", "PATH", "TMPDIR", "VIRTUAL_ENV", "BASH_ENV"})
_OWN_ENV_PREFIXES = ("XDG_", "OPENCODE_")
# Of a launch's processes and threads, those kept for OpenCode itself. It aborts
# when it cannot start a thread, so its commands must not be able to use them all.
_SERVER_THREADS = 256
# What a reviewer's server must not take over from an earlier command.
_SETUP_FOLDERS = ("home", "config", "data", "cache", "state", "tmp", "setup")
# For the coordinator's own steps inside the sandbox: nothing from the agent's
# home, toolchains or virtual environment may stand in for a system tool.
_STEP_ENV = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "HOME": "/nonexistent",
    "TMPDIR": "/tmp",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_NO_REPLACE_OBJECTS": "1",
}

# A committed project config can define local MCP servers, which OpenCode would
# start with the agent. Only listed ones may run, so every server that reads that
# config gets this plugin, loaded last: it removes every other server that is not
# remote, whatever defined it. OpenCode loads it only as a package folder, and
# skips a plugin it cannot load without an error, so ``start`` checks that it runs.
_GUARD = """export default {
  id: %s,
  async setup(ctx) {
    const listed = new Set(%s)
    await ctx.mcp.transform(servers => {
      for (const [name, server] of servers.list())
        if (server?.type !== "remote" && !listed.has(name)) servers.remove(name)
    })
  },
}
"""
_GUARD_PACKAGE = {
    "name": "oc-box-factory-guard",
    "version": "1.0.0",
    "type": "module",
    "main": "index.js",
}

REASONS = {
    "agent": "Use short run and agent names made of letters, digits, '.', '_' or '-'.",
    "project": "The project must be the top folder of a Git repository.",
    "commit": "The requested commit does not exist in the project.",
    "opencode": "OpenCode is not installed where a sandboxed agent can run it.",
    "exists": "An agent with this name already exists in this run.",
    "clone": "The agent's private copy could not be created.",
    "state": "This action does not fit the agent's current state.",
    "prepare": "The dependency command could not be run.",
    "server": "The agent's OpenCode server did not start or has stopped.",
    "api": "The agent's OpenCode server gave no usable reply.",
    "survivors": "Some agent processes could not be stopped; its folder was kept.",
    "bundle": "The agent's commits could not be collected safely.",
    "remove": "The agent folder could not be removed completely.",
    "extra": "An extra agent setting would replace one of its isolation settings.",
    "step": "The command is not valid.",
    "limit": "Reading the agent's work needed more memory or time than allowed.",
    "changes": "The agent's changes could not be listed.",
    "stopped": "The agent was stopped while this was running.",
    "network": "The agent's network setting is not valid.",
    "guard": "OpenCode did not load the block on unlisted MCP servers.",
}


class AgentError(Exception):
    def __init__(self, code, cause=None, limit=None):
        self.code, self.cause = code, cause  # see factory_sandbox.note
        self.limit = limit  # the ``factory_result`` limit its commits are over
        super().__init__(REASONS[code])


@dataclass(frozen=True)
class Checkout:
    commit: str
    dirty: bool  # uncommitted changes exist and the agent does not have them


class StepResult(NamedTuple):
    """One ``run_step`` command. ``returncode`` is None when it timed out."""

    returncode: int | None
    output: bytes
    truncated: bool


@dataclass(frozen=True)
class Step:
    """One dependency command. ``returncode`` is None when it timed out."""

    argv: tuple
    returncode: int | None
    output: str = field(repr=False)


# ---- the user's checkout, read only -------------------------------------------
_ORIGINAL_ENV = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "HOME": "/nonexistent",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_ATTR_NOSYSTEM": "1",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_OPTIONAL_LOCKS": "0",  # never refresh the user's index
    "GIT_ALLOW_PROTOCOL": "",
}


def _original_command(project, *args):
    return [
        _GIT,
        "--no-pager",
        "-C",
        project,
        "-c",
        "safe.directory=" + project,
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesFile=/dev/null",
        *args,
    ]


def _original_git(project, *args, code="project"):
    try:
        done = factory_sandbox.bounded_run(
            _original_command(project, *args),
            env=_ORIGINAL_ENV,
            input=b"",
            timeout=300,
        )
    except factory_sandbox.OverLimit as error:
        raise AgentError("limit", limit=error.limit) from None
    except OSError:
        raise AgentError(code) from None
    if done.returncode:
        raise AgentError(code)
    return done.stdout.decode("utf-8", "surrogateescape")


@contextlib.contextmanager
def _original_pack(project, objects):
    """Stream only what is reachable from ``objects``.

    A local clone would also copy staged, stashed and unreachable content.
    """
    options = *factory_result.PACKING, "pack-objects", "--revs", "--stdout", "-q"
    pack = subprocess.Popen(
        _original_command(project, *options),
        env=_ORIGINAL_ENV,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    factory_sandbox.limit_memory(pack.pid)
    reader, complaints = factory_sandbox.tail_reader(pack.stderr)
    try:
        with contextlib.suppress(BrokenPipeError):
            pack.stdin.write("".join(f"{item}\n" for item in objects).encode())
            pack.stdin.close()
        yield pack.stdout
    finally:
        pack.stdout.close()
        if pack.poll() is None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                pack.wait(30)
            pack.kill()
        pack.wait()
        reader.join(10)
    if pack.returncode and factory_sandbox.ran_out(complaints):
        raise AgentError("limit", limit="memory")


@dataclass(frozen=True)
class _Original:
    commit: str
    dirty: bool
    object_format: str
    shallow: str
    tags: tuple  # (object, ref)
    hidden: tuple  # Git folders outside the project that agents must not see


def _inspect(project, revision):
    top = _original_git(project, "rev-parse", "--show-toplevel").rstrip("\n")
    if os.path.realpath(top) != project:
        raise AgentError("project")
    commit = _original_git(
        project,
        "rev-parse",
        "--verify",
        "--quiet",
        "--end-of-options",
        f"{revision}^{{commit}}",
        code="commit",
    ).strip()
    if not _OBJECT.fullmatch(commit):
        raise AgentError("commit")
    changed = _original_git(
        project,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=normal",
        "--ignore-submodules=all",
    )
    # oc-box's own marker is in every workspace and is not the user's work.
    dirty = any(entry not in ("", "?? .oc-box-id") for entry in changed.split("\0"))
    object_format = _original_git(project, "rev-parse", "--show-object-format").strip()
    common = os.path.realpath(
        _original_git(
            project, "rev-parse", "--path-format=absolute", "--git-common-dir"
        ).rstrip("\n")
    )
    stores = [common]
    with contextlib.suppress(FileNotFoundError):
        with open(os.path.join(common, "objects/info/alternates")) as handle:
            stores += [
                os.path.realpath(os.path.join(common, "objects", line.rstrip("\n")))
                for line in handle
                if line.strip() and not line.startswith("#")
            ]
    shallow = ""
    with contextlib.suppress(FileNotFoundError):
        with open(os.path.join(common, "shallow")) as handle:
            shallow = handle.read()
    tags = []
    for line in _original_git(
        project,
        "for-each-ref",
        f"--merged={commit}",
        f"--count={_TAG_LIMIT}",
        "--format=%(objectname) %(refname)",
        "refs/tags",
    ).splitlines():
        oid, _, ref = line.partition(" ")
        if _OBJECT.fullmatch(oid) and ref.startswith("refs/tags/"):
            tags.append((oid, ref))
    hidden = tuple(
        path
        for path in stores
        if not factory_sandbox.inside(path, project) and os.path.isdir(path)
    )
    return _Original(commit, dirty, object_format, shallow, tuple(tags), hidden)


# ---- processes of one launch ---------------------------------------------------
def _members(gid):
    """Processes whose user namespace maps the group made for one launch."""
    for name in os.listdir("/proc"):
        if name.isdigit() and _belongs(int(name), gid):
            yield int(name)


def _belongs(pid, gid):
    """True while any thread of a process from that launch is still running.

    A process whose first thread exited looks like a zombie although its other
    threads run, so every thread is checked.
    """
    try:
        threads = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return False
    for thread in threads:
        try:
            with open(f"/proc/{pid}/task/{thread}/stat", "rb") as handle:
                state = handle.read(512).rpartition(b") ")[2][:1]
            if state in (b"Z", b"X"):
                continue
            with open(f"/proc/{pid}/task/{thread}/gid_map") as handle:
                fields = handle.read(128).split()
        except OSError:
            continue
        return len(fields) == 3 and fields[0] == str(gid)
    return False


def _send(pid, gid, number):
    try:
        descriptor = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        # Checked after opening, so a recycled process ID cannot be hit.
        if _belongs(pid, gid):
            with contextlib.suppress(ProcessLookupError):
                signal.pidfd_send_signal(descriptor, number)
    finally:
        os.close(descriptor)


def reap(gid, rounds=500):
    """Confirm that nothing from one launch is left. True when none is.

    Ending a launch already kills its whole PID namespace; this checks that, and
    kills anything that is somehow still there. It never reports success for a
    launch with a running thread.
    """
    stopped = set()
    for _ in range(rounds):
        members = set(_members(gid))
        if not members:
            return True
        fresh = members - stopped
        for pid in fresh or members:
            _send(pid, gid, signal.SIGSTOP if fresh else signal.SIGKILL)
        stopped |= fresh
        if not fresh:
            time.sleep(0.02)
    return False


# ---- scripts that run inside the sandbox --------------------------------------
_CLONE_SCRIPT = r"""set -eu
git init -q --object-format="$2" clone
cd clone
git index-pack --stdin >/dev/null
[ ! -f ../setup/shallow ] || cp ../setup/shallow .git/shallow
git update-ref refs/heads/factory "$1"
git symbolic-ref HEAD refs/heads/factory
git update-ref --stdin <../setup/refs
git reset -q --hard
git config user.name "oc-box agent $3"
git config user.email "$3@agents.invalid"
mkdir -p .git/info
printf 'node_modules/\n__pycache__/\n.venv/\n' >>.git/info/exclude
rm -rf ../setup
"""
# Sized before Git reads any of it whole: the uncommitted files "add" would store,
# or with a base the objects "bundle" would. Prints the first limit they are over.
_SIZE_SCRIPT = r"""
import json, os, stat, subprocess, sys

clone, base, limits = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
git = ["git", "--no-replace-objects", "-C", clone, "-c", "core.hooksPath=/dev/null",
       "-c", "core.fsmonitor=false"]
count = total = 0


def add(size):
    global count, total
    count, total = count + 1, total + size
    for name, found in (("content", size), ("unpacked", total), ("objects", count)):
        if found > limits[name]:
            print(name)
            sys.exit(0)


if base:
    listed = subprocess.Popen(git + ["rev-list", "--objects", "--no-object-names",
                                     base + "..HEAD"], stdout=subprocess.PIPE)
    sized = subprocess.Popen(git + ["cat-file", "--batch-check=%(objectsize)"],
                             stdin=listed.stdout, stdout=subprocess.PIPE)
    for line in sized.stdout:
        add(int(line))
    if listed.wait() or sized.wait():
        sys.exit(1)
else:
    listed = subprocess.Popen(git + ["status", "--porcelain", "-z", "--no-renames",
                                     "--untracked-files=all"], stdout=subprocess.PIPE)
    rest = b""
    while chunk := listed.stdout.read(65536):
        *entries, rest = (rest + chunk).split(b"\0")
        for entry in entries:
            try:
                info = os.lstat(os.path.join(os.fsencode(clone), entry[3:]))
                size = info.st_size if stat.S_ISREG(info.st_mode) else 0
            except OSError:  # deleted
                size = 0
            add(size)
    if listed.wait():
        sys.exit(1)
"""

# The bytes of "git status" read before collection gives up: far more than names
# the files a result may change.
_STATUS_BYTES = 64 << 20
# Commits what is left uncommitted, if asked, and says how many commits there are.
# Of "status" only whether it lists anything matters: the listing is counted and
# dropped, neither held nor written out, and one over the cap says "over".
_STATUS_SCRIPT = r"""
import subprocess, sys

base, commit, most = sys.argv[1], sys.argv[2] == "1", int(sys.argv[3])
git = ["git", "-C", "clone", "-c", "core.hooksPath=/dev/null",
       "-c", "core.fsmonitor=false", "-c", "user.name=oc-box agent",
       "-c", "user.email=agent@agents.invalid"]


def listed():
    status = subprocess.Popen(git + ["status", "--porcelain"], stdout=subprocess.PIPE)
    size = 0
    while chunk := status.stdout.read(65536):
        size += len(chunk)
        if size > most:
            print("over")
            sys.exit(0)
    if status.wait():
        sys.exit(1)
    return size > 0


found = listed()
if found and commit:
    subprocess.run(git + ["add", "-A"], check=True)
    message = "Factory: uncommitted agent work"
    subprocess.run(git + ["commit", "-q", "--no-verify", "-m", message], check=True)
    found = listed()
if found:
    print("uncommitted", flush=True)
subprocess.run(git + ["rev-list", "--count", base + "..HEAD"], check=True)
"""
# A throwaway index, so new files are counted and a running agent's own index is
# neither read nor locked.
_CHANGES_SCRIPT = r"""set -eu
cd clone
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export GIT_INDEX_FILE="$scratch/index" GIT_OPTIONAL_LOCKS=0
g() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }
g read-tree "$1"
g add --all --intent-to-add
g diff --numstat -z --no-renames --no-ext-diff --no-textconv "$1" --
"""


class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        directory, name = os.path.split(self.unix_path)
        descriptor = os.open(directory, os.O_PATH | os.O_DIRECTORY)
        try:
            self.sock = socket.socket(socket.AF_UNIX)
            self.sock.settimeout(self.timeout)
            self.sock.connect(f"/proc/self/fd/{descriptor}/{name}")
        finally:
            os.close(descriptor)


def _tool_paths(tools):
    found = [p for p in tools if p.endswith(("/.cargo/bin", "/.bun/bin", "/.deno/bin"))]
    for path in tools:
        if path.endswith("/.nvm/versions"):
            versions = []
            with contextlib.suppress(OSError):
                for name in os.listdir(os.path.join(path, "node")):
                    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", name)
                    if match:
                        versions.append((tuple(map(int, match.groups())), name))
            if versions:
                found.append(os.path.join(path, "node", max(versions)[1], "bin"))
    return found


def _extras(config, env, forward):
    """Copies of the constructor's extra server settings, or AgentError."""
    config, env, forward = dict(config or {}), dict(env or {}), dict(forward or {})
    for name, value in env.items():
        if not (
            isinstance(name, str)
            and isinstance(value, str)
            and name not in _OWN_ENV
            and not name.startswith(_OWN_ENV_PREFIXES)
        ):
            raise AgentError("extra")
    for port, path in forward.items():
        if not (
            type(port) is int
            and 1024 <= port <= 65535
            and port not in (MODEL_PORT, SERVER_PORT)
            and isinstance(path, str)
            and os.path.isabs(path)
        ):
            raise AgentError("extra")
    agents = config.get("agents", {})
    if config.keys() & _OWN_CONFIG or not (
        isinstance(agents, dict) and isinstance(agents.get("title", {}), dict)
    ):
        raise AgentError("extra")
    return copy.deepcopy(config), env, forward


def _proxy_environment():
    """What sends an open agent's clients to its proxy; loopback stays direct."""
    address = f"http://127.0.0.1:{PROXY_PORT}"
    env = {}
    for name in ("HTTP_PROXY", "HTTPS_PROXY"):
        env[name] = env[name.lower()] = address
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost,::1,0.0.0.0"
    env["NODE_USE_ENV_PROXY"] = "1"  # Node reads the variables only with this
    return env


@contextlib.contextmanager
def _standard_input(data):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        yield data
        return
    with tempfile.TemporaryFile() as handle:
        handle.write(data)
        handle.seek(0)
        yield handle


def _unlock(name, parent=None):
    """Make one folder removable, never following a symbolic link.

    The descriptor pins the entry itself, so swapping the name afterwards cannot
    move the permission change to another file.
    """
    pinned = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if stat.S_ISDIR(os.fstat(pinned).st_mode):
            os.chmod(f"/proc/self/fd/{pinned}", 0o700)
    finally:
        os.close(pinned)


def _remove_tree(path):
    """Delete an agent folder once nothing from the agent is running.

    Folders are moved up into the first one and emptied there, so no depth of
    nesting takes more descriptors, recursion or path length. Every step works
    from a descriptor of a real folder and follows no link.
    """
    if not os.path.lexists(path):
        return
    try:
        if not stat.S_ISDIR(os.lstat(path).st_mode):
            os.unlink(path)
            return
        _unlock(path)
        top = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            pending = _clear(top, top)
            while pending:
                name = pending.pop()
                try:
                    folder = os.open(
                        name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=top,
                    )
                except OSError as error:
                    if error.errno not in (errno.ENOTDIR, errno.ELOOP):
                        raise
                    os.unlink(name, dir_fd=top)  # no longer a folder
                    continue
                try:
                    pending += _clear(folder, top)
                finally:
                    os.close(folder)
                os.rmdir(name, dir_fd=top)
        finally:
            os.close(top)
        os.rmdir(path)
    except OSError:
        raise AgentError("remove") from None


def _clear(folder, top):
    """Delete the files in ``folder``; move its folders into ``top`` and name them."""
    with os.scandir(folder) as entries:
        entries = list(entries)
    moved = []
    for entry in entries:
        if entry.is_dir(follow_symlinks=False):
            _unlock(entry.name, folder)  # moving a folder needs write permission
            name = "removing-" + secrets.token_hex(12)
            os.rename(entry.name, name, src_dir_fd=folder, dst_dir_fd=top)
            moved.append(name)
        else:
            os.unlink(entry.name, dir_fd=folder)
    return moved


# What OpenCode or git loads can start programs with the agent's keys, so with
# ``ask`` the user confirms these edits.
CONFIGURATION = (
    "*opencode.json",
    "*opencode.jsonc",
    "*.opencode/*",
    "*.claude/*",
    "*.agents/*",
    "*.git",
    "*.git/*",
)
# The agent's own files. Paths in the checkout are relative and others absolute,
# but OpenCode 2.7 matches an edit in the checkout by its absolute path as well.
AGENT_BOX = "/*/box/*"
# What is read of a copy's links, and confirmed of them, before none of it counts.
_SCAN_ENTRIES, _SCAN_SECONDS, _SCAN_LINKS = 1_000_000, 60, 20_000
_LINKED, _LINKED_CHARS = 500, 100_000  # the latter fits an engine reply
_JUDGE_SECONDS = 20


def wildcard(value, pattern):
    """OpenCode's wildcard match: ``*`` any text, ``?`` one character, and a
    trailing `` *`` also matching nothing."""
    if pattern.endswith(" *") and _glob(value, pattern[:-2]):
        return True
    return _glob(value, pattern)


def _glob(value, pattern):
    """Takes the fixed pieces between stars leftmost first: never backtracks."""
    pieces = [
        re.compile(
            "".join("." if char == "?" else re.escape(char) for char in piece),
            re.DOTALL,
        )
        for piece in pattern.split("*")
    ]
    if len(pieces) == 1:
        return pieces[0].fullmatch(value) is not None
    found = pieces[0].match(value)
    if found is None:
        return False
    position = found.end()
    for piece in pieces[1:-1]:
        found = piece.search(value, position)
        if found is None:
            return False
        position = found.end()
    start = len(value) - len(pattern.rsplit("*", 1)[1])
    return start >= position and pieces[-1].match(value, start) is not None


def is_configuration(action, resource, linked=()):
    patterns = (*CONFIGURATION, AGENT_BOX, *linked)
    return action == "edit" and any(wildcard(resource, p) for p in patterns)


def linked_configuration(links):
    """Further patterns of configuration that a checkout's symbolic links make:
    what linked configuration points at, links that lead to configuration, and
    links that lead out of the checkout, as an edit is named by the path the agent
    used. ``links`` is a list of [path, target]; when it is not one, too much
    would have to be confirmed or judging takes too long, every edit is."""
    try:
        return _judged(links, time.monotonic() + _JUDGE_SECONDS)
    except TimeoutError:
        return ("*",)


def _judged(links, deadline):
    def in_time():
        if time.monotonic() > deadline:
            raise TimeoutError

    if not (
        isinstance(links, list)
        and all(
            isinstance(link, list)
            and len(link) == 2
            and all(isinstance(part, str) for part in link)
            for link in links
        )
    ):
        return ("*",)
    targets = dict(links)

    def followed(path):
        """``path`` with every link in it followed, or None outside the checkout."""
        done, parts, hops = [], path.split("/"), 0
        while parts:
            in_time()
            part, current = parts.pop(0), ""
            if part == "..":
                if not done:
                    return None
                done.pop()
            elif part not in ("", "."):
                current = "/".join([*done, part])
                if current not in targets:
                    done.append(part)
                    continue
                hops += 1
                if hops > 40 or targets[current].startswith("/"):
                    return None
                parts[:0] = targets[current].split("/")
        return "/".join(done)

    def configures(path):
        return any(is_configuration("edit", p) for p in (path, path + "/"))

    pending = [p for p in targets if configures(p)]
    # A link out of the checkout, or to a folder from which one leads out, can
    # take an edit anywhere, the agent's own files included.
    ends = {p: followed(p) for p in targets}
    leaving, leading = {p for p, end in ends.items() if end is None}, {}
    for path, end in ends.items():
        if end is not None:
            leading.setdefault(end, []).append(path)
    queue = list(leaving)
    while queue and len(leaving) <= _LINKED:
        parts = queue.pop().split("/")
        for depth in range(len(parts)):  # every folder that holds it
            in_time()
            for path in leading.pop("/".join(parts[:depth]), ()):
                leaving.add(path)
                queue.append(path)
    found = sorted(leaving)
    while pending and len(found) <= _LINKED:
        in_time()
        target = followed(pending.pop())
        if target is None or target in found:
            continue
        found.append(target)
        # Links in a folder of configuration are configuration as well.
        pending += [p for p in targets if p.startswith(target + "/" if target else "")]
    if "" in found or len(found) > _LINKED:
        return ("*",)
    for path in targets:
        target = followed(path)
        if target is None:
            continue
        if configures(target) or any(f"{target}/".startswith(f"{t}/") for t in found):
            found.append(path)
        else:  # it may be a folder above linked configuration
            below = f"{target}/" if target else ""
            found += [f"{path}/{t[len(below) :]}" for t in found if t.startswith(below)]
        if len(found) > _LINKED:
            return ("*",)
    patterns = tuple(p for t in dict.fromkeys(found) for p in (t, t + "/*"))
    return patterns if sum(map(len, patterns)) <= _LINKED_CHARS else ("*",)


def _copy_links(checkout):
    """Every symbolic link now in ``checkout`` as [path, target], or None where
    they cannot all be read. Nothing is followed."""
    if os.path.islink(checkout):
        return None
    links, entries, folders = [], 0, [""]
    deadline = time.monotonic() + _SCAN_SECONDS
    try:
        while folders:
            folder = folders.pop()
            with os.scandir(os.path.join(checkout, folder)) as listed:
                for entry in listed:
                    entries += 1
                    path = folder + entry.name
                    if entry.is_symlink():
                        target = os.readlink(entry.path)
                        f"{path}{target}".encode()  # else no rule can name it
                        links.append([path, target])
                    # .git folders too: a path through one can leave the copy.
                    elif entry.is_dir(follow_symlinks=False):
                        folders.append(path + "/")
                    if entries > _SCAN_ENTRIES or len(links) > _SCAN_LINKS:
                        return None
            if time.monotonic() > deadline:
                return None
    except (OSError, UnicodeError):
        return None
    return links


def copy_linked(checkout):
    """``linked_configuration`` of the links in ``checkout`` as they are now:
    committed, installed with the dependencies or brought from other agents."""
    return linked_configuration(_copy_links(checkout))


def checkout_rules(rules, checkout, linked=None):
    """``rules`` with each one marked ``checkout`` made to name the files in that
    folder, followed by the confirmations its links ask for (``linked``, or what
    ``copy_linked`` finds).

    Where the links cannot be told, or the folder's path holds a wildcard, which
    OpenCode cannot quote, the files are not named and stay confirmed."""
    if not any(rule.get("checkout") for rule in rules):
        return rules
    if linked is None:
        linked = copy_linked(checkout)
    named = linked != ("*",) and not {"*", "?"} & set(checkout)
    placed = []
    for rule in rules:
        if not rule.get("checkout"):
            placed.append(rule)
            continue
        if named:
            effect = rule["effect"]
            every = f"{checkout}/*"
            placed.append({"action": "edit", "resource": every, "effect": effect})
        placed += [{"action": "edit", "resource": p, "effect": "ask"} for p in linked]
    return placed


class Agent:
    """One agent: ``create``, optionally ``prepare``, ``start``, ``prompt`` and
    ``wait``, then ``stop``, ``collect`` and ``cleanup``.

    ``config_extra``, ``env_extra`` and ``forward_extra`` (loopback port to Unix
    socket) reach the agent's server only, never ``prepare`` or ``run_step``.

    With ``network="open"`` the server and its commands also get name lookups and
    a proxy to every public address (``factory_relay.OpenProxy``). Local or
    private destinations are only those in ``services``, pairs of host and port
    or a ``factory_relay.Services`` shared with other agents; ``self.services``
    can be extended while the agent runs. ``prepare`` and ``run_step`` never get
    this.

    A ``guarded`` server's block removes the local MCP servers not named in
    ``local_servers`` or given in ``config_extra``; what it does not stop is in
    the architecture invariants.
    With ``mcp=False`` no MCP server is used at all. ``denied`` names servers
    that a user-level policy refuses, which needs no plugin. ``user_policies``,
    the user's own, go into that user-level configuration too, where they outrank
    the project's as they do in the workspace.

    With ``project_config=False`` OpenCode loads no configuration, instructions,
    skills, plugins or MCP servers from the checkout, except that it still adds a
    nested ``AGENTS.md`` when it reads a file beside or below it. Keep content
    nobody reviewed out of such a checkout. ``start`` then also empties the home,
    configuration, data, cache, temporary and virtual environment folders, so
    nothing ``prepare`` or ``run_step`` left there is loaded or run; what they
    changed in the checkout itself stays. With ``keep_setup`` those folders stay:
    for an agent that works on other agents' content, after ``prepare`` discarded
    what installing left.

    ``stop`` and ``cancel`` may be called from another thread.
    """

    def __init__(
        self,
        root,
        run,
        name,
        project,
        route,
        *,
        home=None,
        opencode=OPENCODE,
        config_extra=None,
        env_extra=None,
        forward_extra=None,
        network=None,
        services=(),
        public=factory_relay.public_address,
        budget=None,
        run_budget=None,
        project_config=True,
        keep_setup=False,
        read=(),
        local_servers=(),
        mcp=True,
        denied=(),
        user_policies=(),
    ):
        if not all(_NAME.fullmatch(part) for part in (run, name)):
            raise AgentError("agent")
        self._config_extra, self._env_extra, self._forward_extra = _extras(
            config_extra, env_extra, forward_extra
        )
        self.name, self.route = name, route
        self.linked = ()  # what links in the copy made confirmed, see ``session``
        self.project_config = bool(project_config)
        self.keep_setup = bool(keep_setup)
        self.mcp = bool(mcp)
        servers = self._config_extra.get("mcp", {}).get("servers", {})
        given = (n for n, server in servers.items() if server.get("type") == "local")
        self._local_servers = sorted({*local_servers, *given}) if self.mcp else []
        self._denied = sorted(denied) if self.mcp else ["*"]
        self._user_policies = list(user_policies)
        self._guard = f"oc-box.factory-guard-{secrets.token_hex(8)}"
        self.readable = list(read)  # folders of the home its server may read
        self.home = os.path.realpath(home or os.path.expanduser("~"))
        self.project = os.path.realpath(project)
        self.opencode = os.path.realpath(opencode)
        self.directory = os.path.join(os.path.realpath(root), run, name)
        self.box = os.path.join(self.directory, "box")  # all the agent can write
        self.clone = os.path.join(self.box, "clone")
        self.venv = os.path.join(self.box, "venv")
        self._ctl = os.path.join(self.directory, "ctl")
        self._review = os.path.join(self.directory, "review")
        self._results = os.path.join(self.directory, "result")
        self._token = secrets.token_urlsafe(32)
        self._password = secrets.token_urlsafe(32)
        self._gids = set()
        self._launching = threading.Lock()  # one launch, or stopping, at a time
        self._as_installed = False  # packages' code ran and its leftovers remain
        self._steps = set()  # commands running to completion
        self._stops, self._cancelled = 0, False
        self._server = self._relay = self._original = self._drain = None
        self._proxy = self._resolver = None
        self._owned = False  # only a folder this object made may be removed
        self.state = "new"
        self.relay_stats, self.egress_events = {}, []
        self.network_stats = {}  # outcomes of open connections, never where to
        # Spending ceilings; agents of one run share the second one.
        self.budget = budget or factory_relay.Budget()
        self.run_budget = run_budget or factory_relay.run_budget(
            os.path.dirname(self.directory)
        )
        if network not in (None, "open"):
            raise AgentError("network")
        if network and PROXY_PORT in self._forward_extra:
            raise AgentError("extra")
        try:
            if not isinstance(services, factory_relay.Services):
                services = factory_relay.Services(services)
        except (TypeError, ValueError):
            raise AgentError("network") from None
        self.network, self.services = network, services
        self._public = public  # which addresses its proxies and resolver reach

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()

    def _require(self, *states):
        if self.state not in states:
            raise AgentError("state")

    # ---- launching ------------------------------------------------------------
    @property
    def guarded(self):
        """Whether Factory's block on unlisted local servers is loaded: in every
        agent that reads the checkout's configuration or has a setup, whose
        plugins can add servers too."""
        return self.project_config or self.keep_setup

    def environment(self, box=None):
        box = box or self.box
        tools = factory_sandbox.toolchain_dirs(self.home, self.project)
        venv = os.path.join(box, "venv")
        paths = _tool_paths(tools)
        env = {
            "HOME": os.path.join(box, "home"),
            "LANG": "C.UTF-8",
            "TMPDIR": "/tmp",
            "UV_PROJECT_ENVIRONMENT": venv,
            "UV_CACHE_DIR": os.path.join(box, "uv-cache"),
            "UV_PYTHON_DOWNLOADS": "never",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_LSP_DOWNLOAD": "true",
            # As in the workspace: the container stands in for a command sandbox
            # plugin, which would otherwise block every command here.
            "OPENCODE_DISABLE_SANDBOX": "1",
            "OC_BOX_CONTAINER": "1",
        }
        for kind in ("config", "data", "cache", "state"):
            env[f"XDG_{kind.upper()}_HOME"] = os.path.join(box, kind)
        if not self.project_config:
            env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
            env["OPENCODE_DISABLE_CLAUDE_CODE"] = "1"  # also nested CLAUDE.md
        if os.path.isdir(os.path.join(venv, "bin")):
            env["VIRTUAL_ENV"] = venv
            paths.insert(0, os.path.join(venv, "bin"))
        for suffix, variable in (
            ("/.rustup", "RUSTUP_HOME"),
            ("/.local/share/uv/python", "UV_PYTHON_INSTALL_DIR"),
        ):
            for tool in tools:
                if tool.endswith(suffix):
                    env[variable] = tool
        paths += [
            os.path.join(factory_sandbox.RUNTIME_DIR, "bin"),
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
        ]
        env["PATH"] = ":".join(paths)
        return env

    def _spec(self, argv, *, box=None, env=None, cwd=None, forward=None, api_fd=None):
        box = box or self.box
        # The private /tmp. Earlier sandboxed code can replace it, which would
        # make every later launch refuse; nothing of that launch still runs.
        scratch = os.path.join(box, "tmp")
        if os.path.islink(scratch) or not os.path.isdir(scratch):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(scratch)
            os.mkdir(scratch, 0o700)
        gid = 200000 + secrets.randbelow(2**31 - 300000)
        self._gids.add(gid)
        return {
            "agent_dir": box,
            "project": self.project,
            "home": self.home,
            "hide": list(self._original.hidden) if self._original else [],
            "cwd": cwd or box,
            "argv": argv,
            "env": env or self.environment(box),
            "gid": gid,
            "forward": {str(port): path for port, path in (forward or {}).items()},
            "api_fd": api_fd,
            "server_port": SERVER_PORT,
        }

    def _reap(self, *gids):
        for gid in gids or list(self._gids):
            if not reap(gid):
                factory_sandbox.note("reap", "timeout")
                raise AgentError("survivors")
            self._gids.discard(gid)

    def _check_stopped(self, stops):
        if self._cancelled or stops != self._stops:
            raise AgentError("stopped")

    def _run(
        self,
        argv,
        *,
        timeout=600,
        limit=_OUTPUT_LIMIT,
        tail=False,
        stdin=None,
        stops=None,
        sink=None,
        **spec,
    ):
        """Run one command to completion inside the sandbox.

        Returns its status (None on timeout), bounded output and whether output
        was cut. Nothing it started survives. ``stops`` is ``self._stops`` from
        when the operation this belongs to began: a ``stop`` since then ends it.
        """
        stops = self._stops if stops is None else stops
        # What runs with the helpers' environment is Git or one of our scripts, on
        # what an agent may have written: it gets ``MEMORY_LIMIT``.
        helper = spec.get("env") is _STEP_ENV
        with self._launching:
            self._check_stopped(stops)
            spec = self._spec(argv, **spec)
            if helper:
                spec["memory"] = factory_sandbox.MEMORY_LIMIT
            unheard = subprocess.PIPE if helper else subprocess.DEVNULL
            process = factory_sandbox.spawn(
                spec,
                stdin=subprocess.DEVNULL if stdin is None else stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT if tail else unheard,
            )
            self._steps.add(process)
        output, cut, failed, complaints = bytearray(), [], [], bytearray()

        def listen():  # the end of what a helper wrote about failing
            with process.stderr:
                for chunk in iter(lambda: process.stderr.read1(4096), b""):
                    complaints.extend(chunk)
                    del complaints[:-8192]

        def drain():
            written = 0
            with process.stdout:  # only this thread ever touches the stream
                for chunk in iter(lambda: process.stdout.read1(65536), b""):
                    if sink is not None:
                        written += len(chunk)
                        if written > limit or failed:
                            if written > limit:
                                cut.append(True)
                            process.terminate()
                            continue
                        try:
                            sink.write(chunk)
                        except OSError as error:  # a full disk
                            failed.append(error)
                            process.terminate()
                        continue
                    output.extend(chunk)
                    if len(output) > limit:
                        cut.append(True)
                        if tail:
                            del output[:-limit]
                        else:
                            output.clear()
                            process.terminate()

        readers = [threading.Thread(target=drain, daemon=True)]
        if process.stderr is not None:
            readers.append(threading.Thread(target=listen, daemon=True))
        for reader in readers:
            reader.start()
        try:
            status = process.wait(timeout)
        except subprocess.TimeoutExpired:
            status = None
        finally:
            factory_sandbox.end(process)
            self._steps.discard(process)
            self._reap(spec["gid"])
            for reader in readers:
                reader.join(30)
        self._check_stopped(stops)
        if failed:
            raise failed[0]
        if helper:
            if status is None:
                raise AgentError("limit", limit="time")
            said = bytes(complaints) + bytes(output[-8192:])
            if status and factory_sandbox.ran_out(said):
                raise AgentError("limit", limit="memory")
        return status, bytes(output), bool(cut)

    def _check_opencode(self):
        if not os.access(self.opencode, os.X_OK) or not any(
            factory_sandbox.inside(self.opencode, parent)
            for parent in factory_sandbox.SYSTEM_DIRS
        ):
            raise AgentError("opencode")

    def _preflight(self, stops):
        """Build the full sandbox once, so a missing feature refuses up front."""
        model = os.path.join(self._ctl, "preflight.sock")
        api = os.path.join(self._ctl, "preflight-api.sock")
        with (
            factory_relay.unix_listener(model),
            factory_relay.unix_listener(api) as listener,
        ):
            status, _, _ = self._run(
                ["/bin/sh", "-c", ":"],
                env=_STEP_ENV,
                forward={MODEL_PORT: model},
                api_fd=listener.fileno(),
                stops=stops,
            )
        os.unlink(model)
        os.unlink(api)
        if status != 0:
            raise factory_sandbox.Refused("setup")

    # ---- the private copy ------------------------------------------------------
    def create(self, revision="HEAD", *, also=()):
        """Refuse, or make the agent's private copy of one committed state, with
        the commits ``also`` names and their history."""
        self._require("new")
        stops = self._stops
        factory_sandbox.check_host()
        factory_sandbox.check_layout(self.box, self.project, self.home)
        self._check_opencode()
        self._original = _inspect(self.project, revision)
        self._also = tuple(also)
        os.makedirs(os.path.dirname(self.directory), 0o700, exist_ok=True)
        try:
            os.mkdir(self.directory, 0o700)
        except FileExistsError:
            raise AgentError("exists") from None
        self._owned = True
        try:
            for name in ("home", "config", "data", "cache", "state", "tmp", "setup"):
                os.makedirs(os.path.join(self.box, name), 0o700)
            os.mkdir(self._ctl, 0o700)
            os.mkdir(self._results, 0o700)
            self._preflight(stops)
            self._copy(stops)
        except BaseException:
            self._reap()
            _remove_tree(self.directory)
            raise
        self.state = "ready"
        return Checkout(self._original.commit, self._original.dirty)

    def _copy(self, stops):
        original = self._original
        setup = os.path.join(self.box, "setup")
        with open(os.path.join(setup, "refs"), "x", errors="surrogateescape") as handle:
            handle.writelines(f"create {ref} {oid}\n" for oid, ref in original.tags)
        if original.shallow:
            with open(os.path.join(setup, "shallow"), "x") as handle:
                handle.write(original.shallow)
        tags = [oid for oid, _ in original.tags]
        wanted = [original.commit, *self._also, *tags]
        with _original_pack(self.project, wanted) as pack:
            status, _, _ = self._run(
                [
                    "/bin/sh",
                    "-c",
                    _CLONE_SCRIPT,
                    "sh",
                    original.commit,
                    original.object_format,
                    self.name,
                ],
                env=_STEP_ENV,
                stdin=pack,
                timeout=1800,
                stops=stops,
            )
        if status != 0:
            raise AgentError("clone")

    # ---- dependencies ---------------------------------------------------------
    def _public_addresses(self, host):
        return factory_relay.public_addresses(host, self._public)

    def prepare(self, commands, *, timeout=900, serve=True):
        """Run dependency commands that may reach the package registries only.

        Only possible before the agent first starts, so model-written code never
        runs with that route open. Installing runs the packages' own code, so the
        copy is then made anew, keeping the virtual environment, and npm, which
        runs none, installs into that copy. Without ``serve``, for a copy that
        never starts a server, everything stays as installed.
        """
        self._require("ready")
        stops = self._stops
        self._as_installed = True
        path = os.path.join(self._ctl, "registry.sock")
        proxy = factory_relay.EgressProxy(
            path, factory_relay.REGISTRY_HOSTS, resolve=self._public_addresses
        )
        address = f"http://127.0.0.1:{PROXY_PORT}"
        steps = [None] * len(commands)
        # Last, so that nothing the other installations left can shape the
        # node_modules a server finds.
        last = {n for n, argv in enumerate(commands) if serve and argv[0] == "npm"}

        def install(late):
            for number, argv in enumerate(commands):
                if (number in last) is not late:
                    continue
                env = self.environment()
                if late:  # as the server: nothing the others installed
                    self._for_commands_only(env)
                for name in ("HTTPS_PROXY", "HTTP_PROXY"):
                    env[name] = env[name.lower()] = address
                env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
                env["npm_config_ignore_scripts"] = "true"
                env["npm_config_audit"] = env["npm_config_fund"] = "false"
                env["npm_config_update_notifier"] = "false"
                status, output, _ = self._run(
                    ["/usr/bin/env", "--", *argv],
                    env=env,
                    cwd=self.clone,
                    forward={PROXY_PORT: path},
                    timeout=timeout,
                    tail=True,
                    stops=stops,
                )
                steps[number] = Step(
                    tuple(argv), status, output.decode("utf-8", "replace")
                )

        try:
            install(False)
            if serve:
                self._discard_leftovers(stops)
                install(True)
        finally:
            proxy.close()
            self.egress_events = list(proxy.events)
        return steps

    def _discard_leftovers(self, stops):
        """Leave only committed content, the virtual environment and the uv cache
        in the box.

        The rest could hold configuration, plugins, Git settings or programs that
        the server would load with the model relay and the network.
        """
        old = "installed-" + secrets.token_hex(8)
        try:
            _unlock(self.box)
            os.rename(self.clone, os.path.join(self.box, old))  # follows no link
        except OSError:
            raise AgentError("clone") from None
        for name in os.listdir(self.box):
            if name not in (old, "venv", "uv-cache"):
                _remove_tree(os.path.join(self.box, name))
        for name in _SETUP_FOLDERS:
            os.mkdir(os.path.join(self.box, name), 0o700)
        self._copy(stops)
        _remove_tree(os.path.join(self.box, old))
        self._as_installed = False

    def run_step(
        self,
        argv,
        *,
        stdin=None,
        timeout=900,
        limit=_OUTPUT_LIMIT,
        tail=False,
        system=False,
        sink=None,
    ):
        """Run one offline command in the agent's copy, inside its sandbox.

        It gets the agent's environment, or with ``system`` only system tools.
        ``stdin`` is bytes or a file. With ``tail`` the last ``limit`` bytes are
        kept, errors included. Otherwise more than ``limit`` bytes kills the
        command and drops the output: check ``truncated`` before the status,
        which can still be 0. The output is untrusted. With ``sink``, a binary
        file, it goes there instead and is not returned.
        """
        self._require("ready", "stopped")
        if not (
            isinstance(argv, (list, tuple))
            and argv
            and all(isinstance(part, str) and "\0" not in part for part in argv)
            and argv[0]
            and "=" not in argv[0]  # env would read it as a variable
        ):
            raise AgentError("step")
        with _standard_input(stdin) as source:
            status, output, cut = self._run(
                ["/usr/bin/env", "--", *argv],
                env=_STEP_ENV if system else self.environment(),
                cwd=self.clone,
                stdin=source,
                timeout=timeout,
                limit=limit,
                tail=tail,
                sink=sink,
            )
        return StepResult(status, output if tail or not cut else b"", cut)

    def changes(self):
        """What the agent's copy changes compared with the base commit, now.

        Committed, uncommitted and new files as ``{"path", "added", "removed"}``,
        with None counts for binary files. All of it is untrusted and only fit
        for display. It may run while the agent's server does.
        """
        self._require("ready", "running", "stopped")
        try:
            status, output, cut = self._run(
                ["/bin/sh", "-c", _CHANGES_SCRIPT, "sh", self._original.commit],
                env=_STEP_ENV,
                timeout=120,
                limit=_CHANGES_LIMIT,
            )
        # A running agent can disturb its own folder; that is not a run failure.
        except (OSError, factory_sandbox.Refused):
            raise AgentError("changes") from None
        if status != 0 or cut:
            raise AgentError("changes")
        changes = []
        for record in output.split(b"\0"):
            fields = record.split(b"\t", 2)
            if len(fields) == 3:
                added, removed = (
                    int(count) if count.isdigit() else None for count in fields[:2]
                )
                changes.append(
                    {
                        "path": fields[2].decode("utf-8", "replace"),
                        "added": added,
                        "removed": removed,
                    }
                )
        return changes

    # ---- server ---------------------------------------------------------------
    def opencode_config(self):
        """The same shape for every route, so there is one place to extend it."""
        route = self.route
        name = f"{route.provider}/{route.ident}"
        if isinstance(route, factory_relay.CopilotRoute):
            provider = self._copilot_provider(route)
        else:
            provider = self._api_provider(route)
        agents = dict(self._config_extra.get("agents", {}))
        # No session titles: nobody reads them, and each is a paid request that is
        # charged in full when the agent finishes before the reply arrives.
        agents["title"] = {**agents.get("title", {}), "disabled": True}
        # The project could otherwise choose "sh", which reads no BASH_ENV.
        shell = {"shell": "/bin/bash"} if os.path.exists("/bin/bash") else {}
        # With open network access a project could have its sessions published.
        share = {"share": "disabled"} if self.network else {}
        guard = {}
        if self.guarded:
            plugins = self._config_extra.get("plugins", [])
            guard = {"plugins": [*plugins, os.path.join(self.box, "guard")]}
        return {
            **self._config_extra,
            **guard,
            **shell,
            **share,
            "update": "disable",
            "model": name,
            "agents": agents,
            "providers": {route.provider: provider},
        }

    def _relay_url(self):
        return f"http://127.0.0.1:{MODEL_PORT}/{factory_relay.ROUTE}"

    def _api_provider(self, route):
        model = {
            "name": route.model,
            "limit": {"context": route.context, "output": route.output},
        }
        if route.variants:
            model["variants"] = list(route.variants)
        return {
            "package": factory_relay.APIS[route.api].package,
            "settings": {
                "baseURL": self._relay_url(),
                "apiKey": self._token,  # opens the relay, not the provider
            },
            "models": {route.model: model},
        }

    def _copilot_provider(self, route):
        """No sign-in inside the sandbox: only this model, pointed at the relay."""
        settings = {
            # Messages wants /v1 in its base URL, as in OpenCode's Copilot plugin.
            "baseURL": self._relay_url() + ("/v1" if route.api == "anthropic" else ""),
            "apiKey": self._token,
        }
        limit = {"context": route.context, "output": route.output}
        if route.input:
            limit["input"] = route.input
        model = {
            "name": route.ident,
            "modelID": route.model,
            "package": route.package,
            "settings": settings,
            "limit": limit,
            "variants": list(route.variants),
        }
        if route.capabilities:
            model["capabilities"] = route.capabilities
        return {"settings": {"apiKey": self._token}, "models": {route.ident: model}}

    def start(self, *, timeout=90):
        """Start this agent's private, unmodified OpenCode server."""
        self._require("ready")
        stops = self._stops
        if self._as_installed:
            raise AgentError("state")
        forget = not (self.project_config or self.keep_setup)
        if forget and self._steps:
            raise AgentError("state")  # before anything that would stop them
        try:
            with self._launching:
                self._check_stopped(stops)
                if forget:
                    self._forget_setup()
                else:
                    self._write_user_config()
                output = self._launch_server()
            self._await_server(output, time.monotonic() + timeout)
            with self._launching:
                self._check_stopped(stops)
                self._discard_output(self._server.stdout)
            query = urlencode({"location[directory]": self.clone})
            self._json("GET", "/api/location?" + query)
            if self.guarded:
                self._check_guard(query, time.monotonic() + timeout)
        except BaseException as error:
            stopped = self._cancelled or stops != self._stops
            if not stopped and isinstance(error, AgentError):
                factory_sandbox.note("server-start", error.cause or "other")
            self.stop()
            if stopped:
                raise AgentError("stopped") from None
            raise

    def _forget_setup(self):
        """Empty every folder a server loads or runs things from."""
        if self._steps:  # a command still running could put them back
            raise AgentError("state")
        for name in _SETUP_FOLDERS:
            path = os.path.join(self.box, name)
            _remove_tree(path)
            os.mkdir(path, 0o700)
        _remove_tree(self.venv)  # its programs would come first on PATH
        _remove_tree(os.path.join(self.box, "uv-cache"))

    def _for_commands_only(self, env):
        """Take from the server's ``env`` what only commands get, and return it.

        The server, and what its configuration starts, must find system tools and
        nothing installed: a package could have left a ``git`` or ``rg`` of its
        own there, or code that Python runs as it starts. Nor may ``uv run`` take
        up the project there, which installs it anew with the packages' code.
        """
        names = ("VIRTUAL_ENV", "UV_CACHE_DIR", "UV_PROJECT_ENVIRONMENT")
        found = {name: env.pop(name) for name in names if name in env}
        found["UV_NO_PROJECT"], env["UV_NO_PROJECT"] = "0", "1"
        own, paths = os.path.join(self.venv, "bin"), env["PATH"].split(":")
        if own in paths:
            found["PATH"] = env["PATH"]
            env["PATH"] = ":".join(path for path in paths if path != own)
        return found

    def _write_file(self, relative, value):
        """Write a file the launch relies on into real folders of the box, after
        whatever ran there before. Only while nothing runs in the box."""
        *folders, name = relative.split("/")
        folder = self.box
        for part in folders:
            folder = os.path.join(folder, part)
            if os.path.islink(folder) or not os.path.isdir(folder):
                _remove_tree(folder)
                os.mkdir(folder, 0o700)
        path = os.path.join(folder, name)
        _remove_tree(path)
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(value if isinstance(value, str) else json.dumps(value))

    def _write_user_config(self):
        """The user-level configuration, whose policies outrank the project's:
        the user's, then Factory's, the later of which wins. A ``guarded`` server
        also gets the guard, leave to load it and a refusal of the ``denied``
        servers, which does not depend on it."""
        policies = list(self._user_policies)
        if self.guarded:
            guard = os.path.join(self.box, "guard")
            _remove_tree(guard)
            source = _GUARD % (json.dumps(self._guard), json.dumps(self._local_servers))
            self._write_file("guard/index.js", source)
            self._write_file("guard/package.json", _GUARD_PACKAGE)
            allow = {"action": "plugin.use", "resource": guard, "effect": "allow"}
            policies.append(allow)
            policies += [
                {"action": "mcp.use", "resource": name, "effect": "deny"}
                for name in self._denied
            ]
        if policies:
            self._write_file("config/opencode/opencode.json", {"policies": policies})

    def _check_guard(self, query, deadline):
        """Refuse a server that does not run the guard. OpenCode lists plugins
        once it has activated them, which is before any MCP server starts."""
        listed = []
        while not listed:
            if time.monotonic() > deadline:
                raise AgentError("guard", "timeout")
            listed = self._json("GET", "/api/plugin?" + query).get("data")
            if not isinstance(listed, list):
                raise AgentError("guard", "invalid")
            if not listed:
                time.sleep(0.1)
        for plugin in listed:
            if isinstance(plugin, dict) and plugin.get("id") == self._guard:
                state = plugin.get("state")
                if isinstance(state, dict) and state.get("status") == "active":
                    return
        raise AgentError("guard", "check")

    def _launch_server(self):
        """Start the relay and the server; return a descriptor of its output."""
        model = os.path.join(self._ctl, "model.sock")
        self._relay = factory_relay.ModelRelay(
            model,
            self.route,
            self._token,
            budgets=(self.budget, self.run_budget),
        )
        env = {**self.environment(), **self._env_extra}
        commands = self._for_commands_only(env)
        env["BASH_ENV"] = factory_sandbox.COMMAND_LIMITS
        env["OPENCODE_PASSWORD"] = self._password
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps(self.opencode_config())
        forward = {**self._forward_extra, MODEL_PORT: model}
        resolver = None
        if self.network:
            env.update(_proxy_environment())
            forward[PROXY_PORT] = os.path.join(self._ctl, "open.sock")
            resolver = os.path.join(self._ctl, "dns.sock")
            self._proxy = factory_relay.OpenProxy(
                forward[PROXY_PORT], self.services, public=self._public
            )
            self._resolver = factory_relay.DnsResolver(resolver, public=self._public)
        self.state = "running"
        api = os.path.join(self._ctl, "api.sock")
        with factory_relay.unix_listener(api) as listener:
            spec = self._spec(
                [
                    self.opencode,
                    "serve",
                    "--stdio",
                    "--hostname",
                    "127.0.0.1",
                    "--port",
                    str(SERVER_PORT),
                ],
                env=env,
                cwd=self.clone,
                forward=forward,
                api_fd=listener.fileno(),
            )
            if resolver:
                spec["resolver"] = resolver
                connections = factory_relay.OPEN_CONNECTIONS
                spec["connections"] = {str(PROXY_PORT): connections}
            spec["command_processes"] = factory_sandbox.PROCESS_LIMIT - _SERVER_THREADS
            spec["command_env"] = commands
            spec["read"] = self.readable
            # Closing stdin stops the server, also if this process dies.
            self._server = factory_sandbox.spawn(
                spec,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        # A copy, so that ``stop`` closing the stream cannot pull it from under
        # the wait for the server.
        return os.dup(self._server.stdout.fileno())

    def _await_server(self, descriptor, deadline):
        try:
            received = b""
            while b"\n" not in received:
                left = deadline - time.monotonic()
                if left <= 0 or len(received) > 65536:
                    raise AgentError("server", "timeout" if left <= 0 else "invalid")
                if select.select([descriptor], [], [], min(left, 1))[0]:
                    chunk = os.read(descriptor, 4096)
                    if not chunk:
                        raise AgentError("server", self._ending())
                    received += chunk
        finally:
            os.close(descriptor)

    def take_spent(self):
        """See ``ModelRelay.take_spent``."""
        return self._relay.take_spent() if self._relay else ""

    def spend(self):
        """What this agent and its run have used of their budgets."""
        return {"agent": self.budget.snapshot(), "run": self.run_budget.snapshot()}

    def _discard_output(self, stream):
        def discard():
            # Owns the stream: closing it from another thread would block while
            # this one is reading.
            with contextlib.suppress(OSError, ValueError), stream:
                while stream.read1(65536):
                    pass

        self._drain = threading.Thread(target=discard, daemon=True)
        self._drain.start()

    @property
    def alive(self):
        server = self._server  # ``stop`` may run in another thread
        return server is not None and server.poll() is None

    def _ending(self):
        """How the server that stopped answering ended, for the diagnostics."""
        server, status = self._server, None
        if server is not None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                status = server.wait(2)
        return factory_sandbox.exit_cause(status)

    def request(self, method, path, body=None, *, timeout=60, limit=_REPLY_LIMIT):
        """One bounded request to the agent's server; its reply is untrusted."""
        self._require("running")
        # The agent could kill its server and listen in its place.
        if not self.alive:
            cause = self._ending()
            factory_sandbox.note("server-exit", cause)
            raise AgentError("server", cause)
        token = base64.b64encode(f"opencode:{self._password}".encode()).decode()
        connection = _UnixHTTP(os.path.join(self._ctl, "api.sock"), timeout)
        # A reply that trickles in would otherwise outlive the socket timeout.
        watchdog = threading.Timer(
            timeout,
            lambda: connection.sock and connection.sock.shutdown(socket.SHUT_RDWR),
        )
        watchdog.daemon = True
        watchdog.start()
        started, stops = time.monotonic(), self._stops
        try:
            connection.request(
                method,
                path,
                None if body is None else json.dumps(body),
                {
                    "Authorization": f"Basic {token}",
                    "Content-Type": "application/json",
                },
            )
            response = connection.getresponse()
            data = response.read(limit + 1)
            if len(data) > limit:
                raise AgentError("api")
            return response.status, data
        except (OSError, http.client.HTTPException, ValueError) as error:
            late = time.monotonic() - started >= timeout
            cause = "timeout" if late else factory_sandbox.cause_of(error)
            if stops == self._stops:  # not because the agent was stopped
                factory_sandbox.note("server-request", cause)
            raise AgentError("api", cause) from None
        finally:
            watchdog.cancel()
            connection.close()

    def _json(self, method, path, body=None, **options):
        status, data = self.request(method, path, body, **options)
        try:
            value = json.loads(data) if status == 200 else None
        except (ValueError, RecursionError):
            value = None
        if not isinstance(value, dict):
            cause = "http" if status != 200 else "invalid"
            factory_sandbox.note("server-request", cause)
            raise AgentError("api", cause)
        return value

    def _session_path(self, session, suffix="", base="/api/session/"):
        if not isinstance(session, str) or not _SESSION.fullmatch(session):
            raise AgentError("api")
        return base + session + suffix

    def session(self, *, agent="build", permissions=None, variant=None):
        body = {
            "location": {"directory": self.clone},
            "agent": agent,
            "model": {"providerID": self.route.provider, "id": self.route.ident},
            "title": f"Factory {self.name}",  # also stops OpenCode asking for one
        }
        if variant is not None:
            body["model"]["variant"] = variant
        if permissions is not None:
            # Looked at now, with dependencies installed and others' work loaded.
            if any(rule.get("checkout") for rule in permissions):
                self.linked = copy_linked(self.clone)
            placed = checkout_rules(permissions, self.clone, self.linked)
            body["permissions"] = placed
        reply = self._json("POST", "/api/session", body)
        info = reply.get("data", reply)
        session = info.get("id") if isinstance(info, dict) else None
        self._session_path(session)
        return session

    def prompt(self, session, text):
        self._json("POST", self._session_path(session, "/prompt"), {"text": text})

    def wait(self, session, timeout=600):
        """True when the session is idle, False if it is still busy."""
        path = self._session_path(session, "/wait", "/api/experimental/session/")
        started = time.monotonic()
        try:
            status, _ = self.request("POST", path, timeout=timeout)
        except AgentError:
            if self.alive and time.monotonic() - started >= timeout - 1:
                return False
            raise
        if status not in (200, 204):
            raise AgentError("api")
        return True

    def interrupt(self, session):
        path = self._session_path(session, "/interrupt?resume=false")
        return self._json("POST", path).get("interrupted") is True

    def webfetch(self, seconds=30):
        """Whether this OpenCode has a webfetch tool. Its own tools are plugins,
        listed shortly after a location starts; False where that cannot be told."""
        path = "/api/plugin?" + urlencode({"location[directory]": self.clone})
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                listed = self._json("GET", path).get("data")
            except AgentError:
                break
            listed = listed if isinstance(listed, list) else []
            names = [item.get("id") for item in listed if isinstance(item, dict)]
            if "opencode.tool.read" in names:
                return "opencode.tool.webfetch" in names
            time.sleep(0.2)
        return False

    def messages(self, session, limit=100):
        path = self._session_path(session, f"/message?order=asc&limit={int(limit)}")
        data = self._json("GET", path).get("data")
        if not isinstance(data, list):
            raise AgentError("api")
        return data

    def export_session(self, session):
        """The native export of one session, for a later history import.

        Untrusted bytes from the agent's server: never import them unchecked.
        """
        path = self._session_path(session, "/export", "/api/experimental/session/")
        status, data = self.request("GET", path, limit=_EXPORT_LIMIT)
        if status != 200:
            raise AgentError("api")
        return data

    def stop(self):
        """Stop the server and every process the agent ever started.

        Another thread may call this while a command runs: the command is killed
        and the operation it belongs to raises ``AgentError("stopped")``.
        Operations begun afterwards work as usual; ``cancel`` rules them out.
        """
        with self._launching:
            self._stops += 1
            if self._relay is not None:  # first close the way out
                self._relay.close()
                self.relay_stats = self._relay.stats
                self._relay = None
            if self._proxy is not None:
                self._proxy.close()
                self.network_stats = dict(self._proxy.stats)
                self._proxy = None
            if self._resolver is not None:
                self._resolver.close()
                self._resolver = None
            for process in list(self._steps):
                factory_sandbox.end(process)
            server, self._server = self._server, None
            if server is not None:
                if server.poll() not in (None, 0):  # it died by itself
                    cause = factory_sandbox.exit_cause(server.poll())
                    factory_sandbox.note("server-exit", cause)
                with contextlib.suppress(OSError):
                    server.stdin.close()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    server.wait(10)
                factory_sandbox.end(server)
            self._reap()
            # Pipes last, once nothing can hold the other end.
            if self._drain is not None:
                self._drain.join(5)
                self._drain = None
            elif server is not None:
                server.stdout.close()
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(self._ctl, "api.sock"))
            if self.state == "running":
                self.state = "stopped"

    def cancel(self):
        """``stop``, and never launch anything for this agent again."""
        self._cancelled = True
        self.stop()

    # ---- results ----------------------------------------------------------------
    def collect(self, *, commit_leftovers=False):
        """Return the agent's commits as a checked ``git bundle``."""
        self._require("ready", "stopped")
        stops = self._stops
        self._reap()
        base = self._original.commit
        bundle_path = os.path.join(self._results, "result.bundle")
        flag = "1" if commit_leftovers else "0"
        if commit_leftovers:
            self._sized("", stops)  # before "add" reads them
        status, output, cut = self._run(
            ["/usr/bin/python3", "-I", "-B", "-c", _STATUS_SCRIPT, base, flag]
            + [str(_STATUS_BYTES)],
            env=_STEP_ENV,
            stops=stops,
        )
        lines = output.decode("ascii", "replace").split()
        if status == 0 and lines == ["over"]:
            raise AgentError("bundle", limit="status")
        if status != 0 or cut or not lines or not lines[-1].isdigit():
            raise AgentError("bundle")
        uncommitted = "uncommitted" in lines
        if int(lines[-1]) == 0:
            return factory_result.Result(base, base, 0, None, False, uncommitted)
        self._sized(base, stops)  # before "bundle" reads them
        status, data, cut = self._run(
            [
                _GIT,
                "--no-replace-objects",
                "-C",
                self.clone,
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                *factory_result.PACKING,
                "bundle",
                "create",
                "-q",
                "-",
                "HEAD",
                f"^{base}",
            ],
            env=_STEP_ENV,
            timeout=1800,
            limit=_BUNDLE_LIMIT,
            stops=stops,
        )
        if cut:
            raise AgentError("bundle", limit="bundle")
        if status != 0:
            raise AgentError("bundle")
        try:
            factory_result.bundle_prerequisites(data)
            return self._review_bundle(data, bundle_path, uncommitted, stops)
        except factory_result.Over as error:
            raise AgentError("bundle", limit=error.limit) from None
        except (ValueError, KeyError, RecursionError, OSError):
            raise AgentError("bundle") from None
        finally:
            _remove_tree(self._review)

    def _sized(self, base, stops):
        """Refuse what is over a limit before Git reads it: the commits since
        ``base``, or without one the uncommitted files."""
        limits = json.dumps(factory_result.limits())
        status, output, cut = self._run(
            ["/usr/bin/python3", "-I", "-B", "-c", _SIZE_SCRIPT, self.clone, base]
            + [limits],
            env=_STEP_ENV,
            timeout=1800,
            stops=stops,
        )
        if status != 0 or cut:
            raise AgentError("bundle")
        if limit := output.decode("ascii", "replace").strip():
            raise AgentError("bundle", limit=limit)

    def _review_bundle(self, data, bundle_path, uncommitted, stops):
        original = self._original
        _remove_tree(self._review)
        for name in ("tmp", "setup"):
            os.makedirs(os.path.join(self._review, name), 0o700)
        with open(os.path.join(self._review, "in.bundle"), "xb") as handle:
            handle.write(data)
        if original.shallow:
            with open(os.path.join(self._review, "setup/shallow"), "x") as handle:
                handle.write(original.shallow)
        with _original_pack(self.project, [original.commit]) as pack:
            status, report, cut = self._run(
                [
                    "/usr/bin/python3",
                    "-I",
                    "-B",
                    "-c",
                    factory_result.REVIEW_SCRIPT,
                    original.commit,
                    original.object_format,
                    json.dumps(factory_result.limits()),
                ],
                box=self._review,
                env=_STEP_ENV,
                stdin=pack,
                timeout=1800,
                limit=_REVIEW_LIMIT,
                stops=stops,
            )
        if status != 0 or cut:
            raise ValueError("bundle check failed")
        result = factory_result.read_review(
            report, original.commit, bundle_path, uncommitted=uncommitted
        )
        descriptor = os.open(
            bundle_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        return result

    def cleanup(self, *, keep_result=True):
        """Remove the agent's folder. The result bundle is kept unless asked."""
        if self.state == "removed":
            return
        self.stop()
        if not self._owned:
            return
        for path in (self.box, self._ctl, self._review):
            _remove_tree(path)
        if not keep_result:
            _remove_tree(self.directory)
            with contextlib.suppress(OSError):
                os.rmdir(os.path.dirname(self.directory))
        self.state = "removed"
