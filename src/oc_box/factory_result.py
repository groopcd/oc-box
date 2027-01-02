"""Check an agent's result bundle and flag content that runs code when used.

A bundle is untrusted data. It is unpacked only inside a throwaway sandbox that
holds the base history and the bundle, never in the agent's own clone, whose
configuration the agent controls.
"""

import fnmatch
import json
import re
import unicodedata
from dataclasses import dataclass


_OBJECT = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
_MODE = re.compile(r"[0-7]{6}")
_HEADER_LIMIT = 1 << 20

# What one result may hold.
MAX_ENTRIES = 20000
MAX_CONTENT = 128 * 1024 * 1024  # of the changed files before, and apart from that after
# Of the commits read together, the versions the agents replaced included.
UNPACKED_LIMIT = 4 * MAX_CONTENT
OBJECT_LIMIT = 20 * MAX_ENTRIES
FOLDER_LIMIT = 5 * MAX_ENTRIES  # changed folders in one listing
HISTORY_LIMIT = 20 * MAX_ENTRIES  # files, and folders, listed over all commits
# Of one changed path. What lists a path's folders costs the square of its depth:
# far more than apply takes, and little enough to list.
WALK_DEPTH = 256  # folders
WALK_PATH = 4096  # bytes
# So that packing needs no more memory on a computer with many processors.
PACKING = ("-c", "pack.threads=4", "-c", "pack.windowMemory=256m")


def limits():
    """Those in force, as the sandbox scripts name them."""
    return {
        "files": MAX_ENTRIES,
        "content": MAX_CONTENT,
        "unpacked": UNPACKED_LIMIT,
        "objects": OBJECT_LIMIT,
        "folders": FOLDER_LIMIT,
        "history": HISTORY_LIMIT,
        "depth": WALK_DEPTH,
        "path": WALK_PATH,
    }


class Over(ValueError):
    """The agent's commits hold more than a result may; ``limit`` names which."""

    def __init__(self, limit):
        self.limit = limit
        super().__init__(limit)


# Refuses more than a result may hold before doing the work it would cost. Part of
# the review script and of the stage scripts, which set ``command`` and ``env`` for
# Git and fill ``limits``.
BOUNDS_SCRIPT = f"PACKING = {list(PACKING)!r}\n" + r"""
import json, subprocess, sys, zlib

limits, spent = {}, {"unpacked": 0, "objects": 0}


def name(token):
    return token.decode("utf-8", "surrogateescape")


def done(report):
    json.dump(report, sys.stdout)
    # A failure exits non-zero, so that a refused allocation is looked for.
    sys.exit(isinstance(report, dict) and report.get("error") == "engine")


def over(limit):
    done({"error": "artifact", "limit": limit})


def allow(size):
    # Refuse an object before any more of it is read.
    if size > limits["content"]:
        over("content")
    if spent["unpacked"] + size > limits["unpacked"]:
        over("unpacked")


def made_by(delta):
    # The size of the object a delta makes: its second number.
    at = 0
    for _ in range(2):
        value, shift, byte = 0, 0, 128
        while byte & 128:
            byte = delta[at]
            at += 1
            value |= (byte & 127) << shift
            shift += 7
    return value


def measure(data):
    try:
        walk_pack(data)
    except (IndexError, zlib.error):  # cut short, or not what it says
        done({"error": "artifact"})


def walk_pack(data):
    # Refuse a bundle before Git unpacks any of it, as a few kilobytes can hold
    # gigabytes. The pack states each object's size; its data is inflated here in
    # pieces, only to find where the next one starts.
    start, view = data.find(b"\n\n") + 2, memoryview(data)
    if data[start : start + 4] != b"PACK":
        done({"error": "artifact"})
    named = 32 if b"\n@object-format=sha256\n" in data[:start] else 20
    count = int.from_bytes(data[start + 8 : start + 12], "big")
    spent["objects"] += count
    if spent["objects"] > limits["objects"]:
        over("objects")
    at = start + 12
    for _ in range(count):
        byte = data[at]
        at += 1
        kind, size, shift = byte >> 4 & 7, byte & 15, 4
        while byte & 128:
            byte = data[at]
            at += 1
            size |= (byte & 127) << shift
            shift += 7
        if kind == 7:  # a delta against a named object
            at += named
        elif kind == 6:  # or against one that far back
            while data[at] & 128:
                at += 1
            at += 1
        allow(size)
        spent["unpacked"] += size  # inflated here and by Git, whatever it makes
        stream, inflated, first = zlib.decompressobj(), 0, b""
        piece = view[at : at + min(size + 128, 65536)]
        at += len(piece)
        while not stream.eof:
            if not len(piece):
                done({"error": "artifact"})
            out = stream.decompress(piece, 65536)
            inflated += len(out)
            if inflated > size:
                done({"error": "artifact"})
            if len(first) < 32:
                first += out[:32]
            piece = stream.unconsumed_tail
            if not piece and not stream.eof:
                piece = view[at : at + 65536]
                at += len(piece)
        at -= len(stream.unused_data)
        if kind in (6, 7):  # and the object a delta makes
            made = made_by(first)
            allow(made)
            spent["unpacked"] += made


reader = []


def read(kind, oid):
    # One Git process hands out the objects, one at a time.
    if not reader:
        reader.append(subprocess.Popen(command + ["cat-file", "--batch"], env=env,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE))
    git = reader[0]
    git.stdin.write(oid.encode("ascii") + b"\n")
    git.stdin.flush()
    head = git.stdout.readline().split()
    if len(head) != 3 or head[1] != kind:
        done({"error": "engine"})
    data = git.stdout.read(int(head[2]))
    if len(data) != int(head[2]) or git.stdout.read(1) != b"\n":
        done({"error": "engine"})
    return data


def canonical(mode):
    # A recorded mode as Git reads it (its canon_mode): old histories hold
    # others, such as 100664, which Git shows and writes as 100644.
    kind = mode & 0o170000
    if kind == 0o100000:
        return "100755" if mode & 0o100 else "100644"
    return {0o120000: "120000", 0o040000: "040000"}.get(kind, "160000")


def entries(tree):
    # {name, a folder's with "/", which gives Git's order: (mode, object)}
    if tree is None:
        return {}
    data, found, at, size = read(b"tree", tree), {}, 0, len(tree) // 2
    while at < len(data):
        space = data.index(b" ", at)
        nul = data.index(b"\0", space)
        mode = canonical(int(data[at:space], 8))
        at = nul + 1 + size
        key = data[space + 1 : nul] + (b"/" if mode == "040000" else b"")
        found[key] = mode, data[nul + 1 : at].hex()
    return found


def differences(old, new, files="files", folders="folders", tally=None):
    # What differs between two trees, as (fields, path) in the order and form of
    # "diff-tree -r". Walked here, one tree at a time, because Git queues a whole
    # recursive listing, however large, before it prints the first line. Folders
    # count too, as a few shared trees can stand for millions. ``files`` and
    # ``folders`` name the limits; ``tally`` counts over several listings.
    tally = [0, 0] if tally is None else tally

    def changed(a, b, prefix):
        x, y = entries(a), entries(b)
        for key in sorted(x.keys() | y.keys()):
            if x.get(key) != y.get(key):
                yield prefix + key, x.get(key), y.get(key)

    found, within = [], [changed(old, new, b"")]
    while within:
        if (item := next(within[-1], None)) is None:
            within.pop()
            continue
        path, before, after = item
        # A folder's path ends in a slash, which counts toward its depth.
        if path.count(b"/") > limits["depth"] or len(path) > limits["path"]:
            over("path")
        if path.endswith(b"/"):
            tally[1] += 1
            if tally[1] > limits[folders]:
                over(folders)
            within.append(changed(before and before[1], after and after[1], path))
            continue
        tally[0] += 1
        if tally[0] > limits[files]:
            over(files)
        none = "000000", "0" * len(new or old)
        (was, first), (now, last) = before or none, after or none
        if not before or not after:
            status = "D" if before else "A"
        else:
            status = "T" if was[:2] != now[:2] else "M"
        found.append(([was, now, first, last, status], name(path)))
    return found
"""


def _names(text):
    return frozenset(text.split())


# All compared in lower case: some filesystems and tools ignore case.
_BUILD_NAMES = _names(
    "setup.py setup.cfg pyproject.toml conftest.py tox.ini noxfile.py package.json "
    "binding.gyp makefile gnumakefile cmakelists.txt meson.build meson_options.txt "
    "build.rs build.zig cargo.toml rakefile gemfile build.gradle build.gradle.kts "
    "settings.gradle settings.gradle.kts gradlew gradle-wrapper.properties mvnw "
    "maven-wrapper.properties pom.xml dockerfile containerfile compose.yaml "
    "compose.yml docker-compose.yml vagrantfile brewfile justfile taskfile.yml "
    "composer.json flake.nix procfile turbo.json nx.json hatch.toml environment.yml "
    "pnpm-workspace.yaml build build.bazel workspace workspace.bazel "
    # What gets installed and run is decided by these as much as by the manifest.
    "uv.lock poetry.lock pdm.lock pipfile pipfile.lock package-lock.json "
    "npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock bun.lockb cargo.lock "
    "go.mod go.sum gemfile.lock composer.lock flake.lock "
    # Other ecosystems' build files, task runners and toolchain selection.
    "rust-toolchain rust-toolchain.toml go.work go.work.sum sconstruct sconscript "
    "wscript deno.json deno.jsonc deno.lock package.swift package.resolved mix.exs "
    "mix.lock rebar.config dune dune-project stack.yaml setup.hs shard.yml "
    "pubspec.yaml pubspec.lock cpanfile makefile.pl build.pl build.xml cakefile "
    "jakefile guardfile capfile fastfile podfile podfile.lock dangerfile berksfile "
    "magefile.go earthfile tiltfile skaffold.yaml module.bazel .bazelrc "
    ".bazelversion nuget.config vcpkg.json conanfile.py conanfile.txt "
    "hatch_build.py fabfile.py build.boot project.clj deps.edn"
)
# Ordinary names further down; task files at the top of a project.
_TOP_BUILD_NAMES = _names("tasks.py global.json")
_BUILD_PATTERNS = (
    "*.mk",
    "*.cmake",
    "*.bzl",
    "*.nix",
    "*.gemspec",
    "*.gradle",
    "*.gradle.kts",
    "*.props",
    "*.targets",
    "*.csproj",
    "*.fsproj",
    "*.vcxproj",
    "requirements*.txt",
    "constraints*.txt",
    "*.config.js",
    "*.config.cjs",
    "*.config.mjs",
    "*.config.ts",
    "*.config.mts",
    "gulpfile.*",
    "gruntfile.*",
    "*.sbt",
    "*.cabal",
    "*.opam",
    "*.podspec",
    "*.rockspec",
)
# What an agent is told or allowed to run.
_AGENT_FOLDERS = frozenset({".opencode", ".claude", ".agents"})
_AGENT_NAMES = _names(
    "opencode.json opencode.jsonc .mcp.json agents.md claude.md context.md skill.md"
)
_TOOL_FOLDERS = frozenset(
    ".vscode .idea .zed .devcontainer .cargo .helix .cursor .vim .nvim .config "
    ".yarn .mvn .bundle .swiftpm".split()
)
_TOOL_NAMES = _names(
    ".envrc .npmrc .yarnrc .yarnrc.yml .pnpmfile.cjs .pnp.cjs .pylintrc pylintrc "
    ".flake8 mypy.ini .mypy.ini pytest.ini mise.toml .mise.toml mise.local.toml "
    ".tool-versions .python-version .nvmrc bunfig.toml .devcontainer.json .vimrc "
    ".exrc .nvimrc .nvim.lua .gdbinit .lldbinit .rubocop.yml .pryrc .irbrc "
    ".bashrc .zshrc .profile .gitconfig .cursorrules .windsurfrules .clinerules "
    "gemini.md"
)
_TOOL_PATTERNS = (
    ".env",
    ".env.*",
    "*.code-workspace",
    ".eslintrc*",
    ".prettierrc*",
    ".babelrc*",
    ".stylelintrc*",
)
_CI_FOLDERS = frozenset(
    ".github .gitlab .circleci .buildkite .forgejo .gitea .woodpecker".split()
)
_CI_NAMES = _names(
    ".gitlab-ci.yml jenkinsfile azure-pipelines.yml .travis.yml .drone.yml "
    ".woodpecker.yml bitbucket-pipelines.yml appveyor.yml .appveyor.yml .cirrus.yml"
)
_HOOK_FOLDERS = frozenset({".githooks", ".husky"})
_HOOK_NAMES = _names(
    ".gitattributes .gitmodules .pre-commit-config.yaml .pre-commit-hooks.yaml "
    "lefthook.yml lefthook.yaml .lefthook.yml"
)
_SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd", ".pth")
_SCRIPT_NAMES = frozenset({"sitecustomize.py", "usercustomize.py"})


@dataclass(frozen=True)
class Result:
    """What one agent produced. Paths are untrusted and may hold any bytes."""

    base: str
    head: str
    commits: int
    bundle: str | None
    rewritten: bool
    uncommitted: bool
    changes: tuple = ()  # (status, path) between base and head
    flags: tuple = ()  # (path, category) across every commit in the bundle


# Left out of a name by filesystems that fold case when they compare two: what
# Unicode calls default ignorable.
IGNORED_CHARACTERS = (
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
    "\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)


def folded_name(name):
    """A name, or a path, as a filesystem that folds case may read it."""
    if name.isascii():
        return name.lower()
    # One character at a time, as Linux does: decomposing a whole name first
    # would reorder the marks around a mark that folds to a letter.
    text = "".join(unicodedata.normalize("NFD", c).casefold() for c in name)
    return unicodedata.normalize("NFD", re.sub(IGNORED_CHARACTERS, "", text))


def fs_path(path):
    """Also without the trailing dots and spaces some filesystems drop."""
    return "/".join(part.rstrip(". ") for part in folded_name(path).split("/"))


def fs_name(part):
    """One name, also without what NTFS reads as a stream of it."""
    return fs_path(part.partition(":")[0])


def plain_path(path):
    """``fs_path`` without what NTFS reads as a stream of each name."""
    return "/".join(map(fs_name, path.split("/")))


def glob_matches(path, globs):
    """Whether one of ``globs`` matches ``path``, however another filesystem
    may spell them."""
    spelled = {path, folded_name(path), fs_path(path), plain_path(path)}
    return any(
        fnmatch.fnmatchcase(name, glob)
        for glob in {*globs, *map(folded_name, globs)}
        for name in spelled
    )


def categories(mode, path):
    """Why a changed path deserves review before it runs outside the sandbox."""
    found = _categories(mode, fs_path(path))
    plain = _categories(mode, plain_path(path))
    return found + [item for item in plain if item not in found]


def _categories(mode, path):
    parts = path.split("/")
    name, folders = parts[-1], set(parts[:-1])
    found = []

    def matches(patterns):
        return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)

    if mode == "120000":
        found.append("symlink")
    if mode == "160000":
        found.append("submodule")
    if _AGENT_FOLDERS.intersection(parts) or name in _AGENT_NAMES:
        found.append("opencode")
    if folders & _HOOK_FOLDERS or name in _HOOK_NAMES:
        found.append("git-hook")
    if folders & _CI_FOLDERS or name in _CI_NAMES:
        found.append("ci")
    if folders & _TOOL_FOLDERS or name in _TOOL_NAMES or matches(_TOOL_PATTERNS):
        found.append("tooling")
    if (
        name in _BUILD_NAMES
        or matches(_BUILD_PATTERNS)
        or (name in _TOP_BUILD_NAMES and not folders)
    ):
        found.append("build")
    if (
        name.endswith(_SCRIPT_SUFFIXES)
        or name in _SCRIPT_NAMES
        or folders & {"bin", "scripts", "hooks"}
    ):
        found.append("script")
    if mode == "100755":
        found.append("executable")
    return found


def bundle_prerequisites(data):
    """Validate a bundle header carrying exactly one ``HEAD`` ref."""
    end = data.find(b"\n\n", 0, _HEADER_LIMIT)
    lines = data[: max(end, 0)].split(b"\n")
    if end < 0 or lines[0] not in (b"# v2 git bundle", b"# v3 git bundle"):
        raise ValueError("not a git bundle")
    prerequisites, heads = [], []
    for line in lines[1:]:
        if line.startswith(b"@object-format="):
            continue
        if line.startswith(b"-"):
            oid, target = line[1:].split(b" ")[0], prerequisites
        else:
            oid, _, ref = line.partition(b" ")
            if ref != b"HEAD":
                raise ValueError("unexpected bundle reference")
            target = heads
        oid = oid.decode("ascii")
        if not _OBJECT.fullmatch(oid):
            raise ValueError("invalid object in bundle header")
        target.append(oid)
    if len(heads) != 1 or not prerequisites:
        raise ValueError("unexpected bundle contents")
    return prerequisites


# Runs with python3 -I inside the throwaway sandbox. The base pack arrives on
# standard input; the agent's bundle is ./in.bundle.
REVIEW_SCRIPT = BOUNDS_SCRIPT + r"""
import os, shutil

base, object_format = sys.argv[1], sys.argv[2]
limits.update(json.loads(sys.argv[3]))
command = ["git", "--git-dir=repo.git", "-c", "core.hooksPath=/dev/null"] + PACKING
env = None  # the sandbox's own


def git(*args):
    return subprocess.run(command + list(args), check=True, stdout=subprocess.PIPE).stdout


def entries_of(found):
    kept = {(fields[1], fields[4], path) for fields, path in found}
    return sorted(kept, key=lambda item: item[2])


subprocess.run(
    ["git", "init", "-q", "--bare", "--object-format=" + object_format, "repo.git"],
    check=True,
)
subprocess.run(command + ["index-pack", "--stdin"], check=True, stdout=subprocess.DEVNULL)
if os.path.exists("setup/shallow"):
    shutil.copyfile("setup/shallow", "repo.git/shallow")
git("update-ref", "refs/factory/base", base)
with open("in.bundle", "rb") as handle:
    measure(handle.read())  # before Git unpacks any of it
git(
    "-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=true",
    "fetch", "-q", "--no-tags", "./in.bundle", "HEAD:refs/factory/result",
)
head = git("rev-parse", "--verify", "refs/factory/result^{commit}").decode().strip()
linear = subprocess.run(command + ["merge-base", "--is-ancestor", base, head])
span = base + ".." + head


def tree_of(commit):
    return read(b"commit", commit)[5 : 5 + len(commit)].decode("ascii")


changes = entries_of(differences(tree_of(base), tree_of(head)))  # before history
history, walked = [], [0, 0]
for line in git("rev-list", "--parents", span).decode("ascii").splitlines():
    commit, *parents = line.split()
    for parent in parents or [None]:
        history += differences(parent and tree_of(parent), tree_of(commit),
                               "history", "history", walked)
json.dump(
    {
        "head": head,
        "linear": linear.returncode == 0,
        "commits": int(git("rev-list", "--count", span)),
        "changes": changes,
        "history": entries_of(history),
    },
    sys.stdout,
)
"""


def read_review(data, base, bundle, *, uncommitted):
    """Turn the throwaway sandbox's report into a Result, or raise ValueError."""
    report = json.loads(data)
    if isinstance(report, dict) and isinstance(report.get("limit"), str):
        raise Over(report["limit"])

    def entries(value):
        if not isinstance(value, list):
            raise ValueError("invalid review report")
        for item in value:
            if (
                not isinstance(item, list)
                or len(item) != 3
                or not all(isinstance(part, str) for part in item)
                or not _MODE.fullmatch(item[0])
                or not re.fullmatch(r"[A-Z]", item[1])
                or not item[2]
            ):
                raise ValueError("invalid review report")
        return value

    if (
        not isinstance(report, dict)
        or not _OBJECT.fullmatch(str(report.get("head")))
        or type(report.get("linear")) is not bool
        or type(report.get("commits")) is not int
    ):
        raise ValueError("invalid review report")
    changes, history = entries(report["changes"]), entries(report["history"])
    flags = sorted(
        {
            (path, category)
            for mode, _, path in (*changes, *history)
            for category in categories(mode, path)
        }
    )
    return Result(
        base=base,
        head=report["head"],
        commits=report["commits"],
        bundle=bundle,
        rewritten=not report["linear"],
        uncommitted=uncommitted,
        changes=tuple((status, path) for _, status, path in changes),
        flags=tuple(flags),
    )
