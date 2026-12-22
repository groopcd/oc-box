"""Check an agent's result bundle and flag content that runs code when used.

A bundle is untrusted data. It is unpacked only inside a throwaway sandbox that
holds the base history and the bundle, never in the agent's own clone, whose
configuration the agent controls.
"""

import fnmatch
import json
import re
from dataclasses import dataclass


_OBJECT = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
_MODE = re.compile(r"[0-7]{6}")
_HEADER_LIMIT = 1 << 20

_BUILD_NAMES = frozenset(
    "setup.py setup.cfg pyproject.toml conftest.py tox.ini noxfile.py package.json "
    "binding.gyp Makefile makefile GNUmakefile CMakeLists.txt meson.build build.rs "
    "Cargo.toml Rakefile Gemfile build.gradle build.gradle.kts settings.gradle "
    "settings.gradle.kts pom.xml Dockerfile Containerfile compose.yaml compose.yml "
    "docker-compose.yml justfile Justfile Taskfile.yml composer.json flake.nix "
    "Procfile".split()
)
_BUILD_PATTERNS = (
    "*.mk",
    "*.gemspec",
    "*.config.js",
    "*.config.cjs",
    "*.config.mjs",
    "*.config.ts",
    "*.config.mts",
)
_TOOL_FOLDERS = frozenset({".vscode", ".idea", ".zed", ".devcontainer", ".cargo"})
_TOOL_NAMES = frozenset(
    {".envrc", ".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs", ".pnp.cjs"}
)
_CI_FOLDERS = frozenset({".github", ".gitlab", ".circleci", ".buildkite"})
_CI_NAMES = frozenset({".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml"})
_HOOK_FOLDERS = frozenset({".githooks", ".husky"})
_HOOK_NAMES = frozenset(
    {
        ".gitattributes",
        ".gitmodules",
        ".pre-commit-config.yaml",
        ".pre-commit-hooks.yaml",
        "lefthook.yml",
        "lefthook.yaml",
        ".lefthook.yml",
    }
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


def categories(mode, path):
    """Why a changed path deserves review before it runs outside the sandbox."""
    parts = path.split("/")
    name, folders = parts[-1], set(parts[:-1])
    found = []
    if mode == "120000":
        found.append("symlink")
    if mode == "160000":
        found.append("submodule")
    if ".opencode" in parts or name in ("opencode.json", "opencode.jsonc", ".mcp.json"):
        found.append("opencode")
    if folders & _HOOK_FOLDERS or name in _HOOK_NAMES:
        found.append("git-hook")
    if folders & _CI_FOLDERS or name in _CI_NAMES:
        found.append("ci")
    if folders & _TOOL_FOLDERS or name in _TOOL_NAMES:
        found.append("tooling")
    if name in _BUILD_NAMES or any(
        fnmatch.fnmatchcase(name, pattern) for pattern in _BUILD_PATTERNS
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
REVIEW_SCRIPT = r"""
import json, os, shutil, subprocess, sys

base, object_format = sys.argv[1], sys.argv[2]
command = ["git", "--git-dir=repo.git", "-c", "core.hooksPath=/dev/null"]


def git(*args):
    return subprocess.run(command + list(args), check=True, stdout=subprocess.PIPE).stdout


def raw(*args):
    tokens = git(*args).split(b"\0")
    entries, index = set(), 0
    while index < len(tokens):
        token = tokens[index].lstrip(b"\n")
        if token.startswith(b":"):
            fields = token.decode("ascii").split()
            path = tokens[index + 1].decode("utf-8", "surrogateescape")
            entries.add((fields[1], fields[4], path))
            index += 2
        else:
            index += 1
    return sorted(entries, key=lambda item: item[2])


subprocess.run(
    ["git", "init", "-q", "--bare", "--object-format=" + object_format, "repo.git"],
    check=True,
)
subprocess.run(command + ["index-pack", "--stdin"], check=True, stdout=subprocess.DEVNULL)
if os.path.exists("setup/shallow"):
    shutil.copyfile("setup/shallow", "repo.git/shallow")
git("update-ref", "refs/factory/base", base)
git(
    "-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=true",
    "fetch", "-q", "--no-tags", "./in.bundle", "HEAD:refs/factory/result",
)
head = git("rev-parse", "--verify", "refs/factory/result^{commit}").decode().strip()
linear = subprocess.run(command + ["merge-base", "--is-ancestor", base, head])
span = base + ".." + head
log = ("log", "-m", "--raw", "-z", "--no-renames", "--no-abbrev", "--format=", span)
json.dump(
    {
        "head": head,
        "linear": linear.returncode == 0,
        "commits": int(git("rev-list", "--count", span)),
        "changes": raw(
            "diff-tree", "-r", "-z", "--no-renames", "--no-abbrev", base, head
        ),
        "history": raw(*log),
    },
    sys.stdout,
)
"""


def read_review(data, base, bundle, *, uncommitted):
    """Turn the throwaway sandbox's report into a Result, or raise ValueError."""
    report = json.loads(data)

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
