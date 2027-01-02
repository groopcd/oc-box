"""Factory combine, verify and export steps inside the workspace container.

Git touches agent data only inside agent sandboxes. The handlers at the end are
what the engine calls for ``factory_orch_stages``; model-written code runs only
through ``Agent.prepare`` and ``Agent.run_step``.

Nothing here writes the user's checkout for an apply: the engine exports the
result and the host verifies, shows and writes it (``factory_writeset``,
``factory_checkout``). The exception is ``stage-recover``, for an apply that an
earlier release, running here, did not finish. It changes the checkout, so only
on the user's request. Reply: ``{"state": "clean" | "restored" | "applied",
"head", "kept": [path], "saved": [[path, place]]}`` or ``{"state":
"incomplete", "code", "paths"}``; calling again is safe.
"""

import base64
import contextlib
import errno
import hashlib
import json
import os
import secrets
import stat
import tempfile

if __package__:
    from . import factory_agent, factory_result, factory_sandbox, factory_screenshot
    from . import file_preview_png
    from .factory_checkout import (
        ApplyError,
        apply_in_workspace,
        line_endings,
        recover,
    )
    from .factory_text import LINE_ROOM, fitting, fitting_end, visible
    from .factory_writeset import (
        FILE_SHOWN,
        MAX_CONTENT,
        MAX_ENTRIES,
        OBJECT as _OBJECT,
        WriteSet,
        blocked_reason,
        canonical_mode,
        listed_flags,
        parents,
        section as _section,
        unsafe_path,
        write_record,
    )
else:
    import factory_agent
    import factory_result
    import factory_sandbox
    import factory_screenshot
    import file_preview_png
    from factory_checkout import (
        ApplyError,
        apply_in_workspace,
        line_endings,
        recover,
    )
    from factory_text import LINE_ROOM, fitting, fitting_end, visible
    from factory_writeset import (
        FILE_SHOWN,
        MAX_CONTENT,
        MAX_ENTRIES,
        OBJECT as _OBJECT,
        WriteSet,
        blocked_reason,
        canonical_mode,
        listed_flags,
        parents,
        section as _section,
        unsafe_path,
        write_record,
    )


_GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "HOME": "/nonexistent",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_ATTR_NOSYSTEM": "1",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_ALLOW_PROTOCOL": "",
}


# ---- the checkout, only read --------------------------------------------------------
def _run_git(project, args, env, allowed, data=None):
    try:
        done = factory_sandbox.bounded_run(
            [
                "/usr/bin/git",
                "--no-pager",
                "-C",
                project,
                "-c",
                "safe.directory=" + project,
                "-c",
                "core.fsmonitor=false",
                *args,
            ],
            env=env,
            input=data or b"",
            timeout=120,
        )
    except factory_sandbox.OverLimit as error:
        raise ApplyError(error.limit) from None
    except OSError:
        raise ApplyError("repository") from None
    if done.returncode not in allowed:
        raise ApplyError("repository")
    return done.stdout.decode("utf-8", "surrogateescape")


def _git(project, *args, allowed=(0,), data=None):
    settings = ("-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null")
    return _run_git(project, (*settings, *args), _GIT_ENV, allowed, data)


def _config(project, key, kind=None):
    """One setting as the user's Git sees it. Reading settings runs nothing."""
    env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": os.path.expanduser("~"),
    }
    args = ["config", *([f"--type={kind}"] if kind else []), "--get", key]
    return _run_git(project, args, env, (0, 1)).rstrip("\n")


def _converted(project, paths):
    """Paths Git checks out with CRLF line endings from LF content, whatever
    they hold now."""
    autocrlf = _config(project, "core.autocrlf").lower()
    native = _config(project, "core.eol").lower()
    asked = b"".join(os.fsencode(path) + b"\0" for path in paths)
    answers = _git(
        project, "check-attr", "-z", "--stdin", "text", "eol", data=asked
    ).split("\0")
    attributes = {}
    for path, name, value in zip(*[iter(answers)] * 3):
        attributes.setdefault(path, {})[name] = value
    return {
        path
        for path, found in attributes.items()
        if found["eol"] == "crlf"
        or (autocrlf == "true" and found["text"] != "unset" and found["eol"] != "lf")
        or (native == "crlf" and found["text"] in ("set", "auto"))
    }


# ---- Git on agent data: only ever inside an agent sandbox --------------------------
_BUNDLE_LIMIT = 256 * 1024 * 1024  # all bundles of one step together
_REPORT_LIMIT = 64 * 1024 * 1024
_DIFF_LIMIT = 8 * 1024 * 1024
# What the commits read by one step may hold, refused before Git unpacks any.
_UNPACKED_LIMIT = factory_result.UNPACKED_LIMIT
_OBJECT_LIMIT = factory_result.OBJECT_LIMIT
_FOLDER_LIMIT = factory_result.FOLDER_LIMIT
# What the derive script writes to disk: both sides, the hunks and a line each.
_STREAM_LIMIT = 2 * MAX_CONTENT + _DIFF_LIMIT + 64 * 1024 * 1024
_PAGE = 64 * 1024  # characters; below the 1 MiB protocol line however escaped
_TAIL = 64 * 1024
_NAMES_PAGE, _NAMES_BYTES = 500, 128 * 1024  # unrestored paths in one reply
_EXPORT_CHUNK = 512 * 1024  # of the export in one reply, within a protocol line
_STEP_TIMEOUT = 1800
_WORK_TIMEOUT = 900  # each preparation or check
_COMBINED, _SHOWN, _STATE = "combined.bundle", "combined.diff", "combined.json"
# Below the run folder: the candidate a round builds, and a folder per adopted
# round's result, named by its commit. A slot is complete once it has its name.
_ROUND, _SLOTS = "round", "results"
# Screenshots are kept in memory, as they can show secrets; only a reviewer's own
# copy gets them, and they go with it.
_SHOT_PAGE = 512 * 1024  # base64 characters of one reply
_SHOWN_SHOTS, _SHOWN_SHOT_BYTES = 6, 3 * 1024 * 1024  # that reviewers get


def _settled_in(path):
    """The file in which a resolver settles the collided ``path``. OpenCode takes
    a nested AGENTS.md as instructions, so one is settled under another name."""
    aside = os.path.basename(path) == "AGENTS.md"
    return path + ".factory-collided" if aside else path


# Shared start of the scripts below, run with python3 -I. argv: clone, arguments.
# Bundles arrive on standard input.
_PRELUDE = factory_result.BOUNDS_SCRIPT + r"""
import base64, os, re

clone, args = sys.argv[1], sys.argv[2:]
env = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "HOME": "/nonexistent",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_ATTR_NOSYSTEM": "1",
    "GIT_NO_REPLACE_OBJECTS": "1",
}
for role in ("AUTHOR", "COMMITTER"):
    env["GIT_%s_NAME" % role] = "oc-box Factory"
    env["GIT_%s_EMAIL" % role] = "factory@agents.invalid"
    env["GIT_%s_DATE" % role] = "@0 +0000"
command = ["git", "-C", clone, "-c", "core.hooksPath=/dev/null",
           "-c", "core.attributesFile=/dev/null", "-c", "core.fsmonitor=false",
           # No background upkeep: the copy is removed right after the step.
           "-c", "maintenance.auto=false", "-c", "gc.auto=0"] + PACKING


def run(*a, **options):
    return subprocess.run(command + list(a), env=env, stdout=subprocess.PIPE, **options)


def git(*a, **options):
    return run(*a, check=True, **options).stdout


def text(*a):
    return git(*a).decode("ascii").strip()


def frames():
    head = json.loads(sys.stdin.buffer.readline())
    limits.update(head["limits"])
    return [sys.stdin.buffer.read(size) for size in head["sizes"]]


def fetch(data, ref):
    measure(data)
    path = os.path.join(clone, ".git", "factory-in.bundle")
    with open(path, "wb") as handle:
        handle.write(data)
    # The check rejects ".git", ".." and other hostile names in the trees.
    fetched = run("-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=true",
                  "fetch", "-q", "--no-tags", path, "+HEAD:" + ref)
    os.unlink(path)
    if fetched.returncode:
        done({"error": "artifact"})
    return text("rev-parse", "--verify", ref + "^{commit}")


def tree(commit):
    return text("rev-parse", "--verify", commit + "^{tree}")


def commit_on(parent, tree_id, message="Factory: combined agent work"):
    return text("commit-tree", tree_id, "-p", parent, "-m", message)


def descends(base, head):
    return run("merge-base", "--is-ancestor", base, head).returncode == 0
"""

_MERGE_SCRIPT = (
    _PRELUDE
    + r"""
base = args[0]
# The commit the work goes onto; a move's is newer than the work's own base.
onto = args[1] if len(args) > 1 else base
# No attributes at all: a committed "merge=union" must not hide a collision.
env["GIT_ATTR_SOURCE"] = text("hash-object", "-t", "tree", "-w", "/dev/null")
heads = []
for number, data in enumerate(frames()):
    head = fetch(data, "refs/factory/r%d" % number)
    if not descends(base, head):
        done({"error": "artifact"})
    differences(tree(base), tree(head))  # bounded, before anything walks them
    heads.append(head)
current, found, labels = tree(onto), {}, []
for head in heads:
    # Commits with the base as only parent make it the merge base.
    theirs = commit_on(base, tree(head), "theirs")
    ours = commit_on(base, current, "ours")
    merged = run("merge-tree", "--write-tree", "--name-only", "-z", ours, theirs)
    if merged.returncode not in (0, 1):
        done({"error": "engine"})
    tokens = merged.stdout.split(b"\0")
    current = tokens[0].decode("ascii")
    if merged.returncode == 0:
        continue
    labels.append(ours.encode())
    end = tokens.index(b"", 1)
    kinds, index = {}, end + 1
    while index < len(tokens) - 1:
        size = int(tokens[index])
        kind = name(tokens[index + 1 + size])
        if kind.startswith("CONFLICT"):
            for token in tokens[index + 1 : index + 1 + size]:
                word = kind.partition("(")[2].rstrip(")")
                kinds.setdefault(name(token), set()).add(word)
        index += size + 3
    paths = [name(token) for token in tokens[1:end]] or sorted(kinds)
    if not paths:
        done({"error": "engine"})
    for path in paths:
        found.setdefault(path, set()).update(kinds.get(path, {"unknown"}))


def marked(path):
    # Git calls a link conflict "contents" too, but keeps one side unmarked.
    listed = git("--literal-pathspecs", "ls-tree", "-z", current, "--", path)
    if not listed.startswith((b"100644 blob ", b"100755 blob ")):
        return False
    lines = git("cat-file", "blob", listed.split()[2].decode()).split(b"\n")
    return any(line.startswith(b"<<<<<<< " + label) for line in lines for label in labels)


if not found and current == tree(onto):
    done({"empty": True})
resolvable = all(kinds == {"contents"} and marked(path) for path, kinds in found.items())
commit = commit_on(onto, current)
git("update-ref", "HEAD", commit)
done({
    "head": commit,
    "conflicts": sorted([path, sorted(kinds)] for path, kinds in found.items()),
    "resolvable": resolvable,
})
"""
)

_RESOLVE_SCRIPT = (
    _PRELUDE
    + r"""
base = args[0]
marker_data, resolved_data, paths = frames()  # as many paths fit no command line
conflicted, settled_in = json.loads(paths)
conflicted = set(conflicted)
marker = fetch(marker_data, "refs/factory/marker")
resolved = fetch(resolved_data, "refs/factory/resolved")
if not descends(base, resolved):
    done({"error": "artifact"})
differences(tree(base), tree(resolved))  # bounded, before read-tree walks them
if settled_in:  # back where they belong, before anything is compared
    env["GIT_INDEX_FILE"] = os.path.join(clone, ".git", "factory-index")
    git("read-tree", resolved)
    for path, aside in settled_in.items():
        fields = git("--literal-pathspecs", "ls-files", "-s", "-z", "--", aside).split()
        if not fields or fields[0] not in (b"100644", b"100755"):
            done({"error": "conflicts"})
        entry = "%s,%s,%s" % (fields[0].decode(), fields[1].decode(), path)
        git("update-index", "--add", "--cacheinfo", entry)
        git("update-index", "--force-remove", "--", aside)
    resolved = commit_on(base, text("write-tree"))
changed = {path for _, path in differences(tree(marker), tree(resolved))}
# The resolver may only touch what collided, so it cannot drop other work.
if not changed <= conflicted:
    done({"error": "conflicts"})


def markers(commit, path):
    # Counted by kind: an existing "=======" line must not excuse a "<<<<<<<".
    shown = run("cat-file", "blob", commit + ":" + path, stderr=subprocess.DEVNULL)
    content = b"" if shown.returncode else shown.stdout
    kinds = (rb"<{7}(?: [^\n]*)?", rb">{7}(?: [^\n]*)?", rb"\|{7}(?: [^\n]*)?", rb"={7}")
    return [len(re.findall(rb"(?m)^" + kind + rb"\r?$", content)) for kind in kinds]


for path in conflicted:
    if any(map(int.__gt__, markers(resolved, path), markers(base, path))):
        done({"error": "conflicts"})
if tree(resolved) == tree(base):
    done({"empty": True})
commit = commit_on(base, tree(resolved))
git("update-ref", "HEAD", commit)
done({"head": commit})
"""
)

_FIXED_SCRIPT = (
    _PRELUDE
    + r"""
base = args[0]
previous_data, fixed_data = frames()
previous = fetch(previous_data, "refs/factory/previous")
fixed = fetch(fixed_data, "refs/factory/fixed")
# Nothing would be left to apply.
if tree(fixed) == tree(base):
    done({"empty": True})
# A fixer adds to the work it was given; it cannot rewrite it away.
if not descends(previous, fixed):
    done({"error": "artifact"})
differences(tree(base), tree(fixed))  # bounded, before anything walks them
if tree(fixed) == tree(previous):
    done({"unchanged": True})
changed = [path for _, path in differences(tree(previous), tree(fixed))]
commit = commit_on(base, tree(fixed))
git("update-ref", "HEAD", commit)
done({"head": commit, "changed": changed})
"""
)

# Writes a header line, then for each entry a line and its old content, new content
# and hunks as they are, so that nothing has to hold them all.
_DERIVE_SCRIPT = (
    _PRELUDE
    + f"IGNORED = {factory_result.IGNORED_CHARACTERS!r}\n"
    + r"""
base = args[0]
shown, most_diff = map(int, args[1:3])
data, excludes = frames()
head = fetch(data, "refs/factory/combined")
del data
if text("rev-list", "--parents", "-n", "1", head).split() != [head, base]:
    done({"error": "artifact"})
entries = [[path, *fields[:4]]
           for fields, path in differences(tree(base), tree(head))]


def blob_ids(side):
    return [e[3 + side] for e in entries if e[1 + side] not in ("000000", "160000")]


for side in (0, 1):
    asked = "".join(oid + "\n" for oid in blob_ids(side)).encode()
    sizes = git("cat-file", "--batch-check=%(objectsize)", input=asked).split()
    if sum(map(int, sizes)) > limits["content"]:
        over("content")

# A folder Git would treat as a repository runs the commands in its config.
# Names are compared as a filesystem that folds case may read them.
import unicodedata


def fs_name(part):
    text = part.partition(":")[0]
    if text.isascii():
        return text.lower().rstrip(". ")
    text = "".join(unicodedata.normalize("NFD", c).casefold() for c in text)
    return unicodedata.normalize("NFD", re.sub(IGNORED, "", text)).rstrip(". ")


listed = {}
for path in git("ls-tree", "-r", "-z", "--name-only", head).split(b"\0"):
    parts = [fs_name(part) for part in name(path).split("/")]
    for index in range(1, len(parts)):
        listed.setdefault("/".join(parts[:index]), set()).add(parts[index])
layouts = {folder for folder, names in listed.items()
           if "head" in names and ("commondir" in names or {"objects", "refs"} <= names)}
bare = [e[0] for e in entries if e[2] != "000000" and any(
    "/".join(map(fs_name, e[0].split("/"))).startswith(folder + "/")
    for folder in layouts)]

# New files the ignore rules will hide from "git status" after applying.
git("reset", "-q", "--hard", head)
with open(os.path.join(clone, ".git", "info", "exclude"), "wb") as handle:
    handle.write(excludes)
added = b"".join(os.fsencode(e[0]) + b"\0" for e in entries if e[1] == "000000")
ignored = []
if added:
    found = run("check-ignore", "--no-index", "-z", "--stdin", input=added)
    if found.returncode not in (0, 1):
        done({"error": "engine"})
    ignored = [name(path) for path in found.stdout.split(b"\0") if path]

out = sys.stdout.buffer


def put(value):
    out.write(json.dumps(value).encode() + b"\n")


put({"head": head, "count": len(entries), "bare": bare, "ignored": ignored})

# One Git process gives every blob, so that one entry is held at a time.
blobs = subprocess.Popen(command + ["cat-file", "--batch"], env=env,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def blob_of(mode, oid):
    if mode in ("000000", "160000"):
        return None
    blobs.stdin.write(oid.encode("ascii") + b"\n")
    blobs.stdin.flush()
    size = int(blobs.stdout.readline().split()[2])
    data = blobs.stdout.read(size)
    if len(data) != size or blobs.stdout.read(1) != b"\n":
        done({"error": "engine"})
    return data


# The diff is Git's: a pure Python one can take minutes on unlucky input.
empty = git("hash-object", "-w", "--stdin", input=b"").decode("ascii").strip()
diffed = 0
for path, old_mode, new_mode, old_oid, new_oid in entries:
    sides = [blob_of(old_mode, old_oid), blob_of(new_mode, new_oid)]
    before, after = (side or b"" for side in sides)
    hunks = b"" if before == after else None
    if hunks is None and max(len(before), len(after)) <= shown \
            and b"\0" not in before + after:
        pair = [oid if side is not None else empty
                for oid, side in zip((old_oid, new_oid), sides)]
        made = git("diff", "--no-color", "--no-ext-diff", "--no-textconv",
                   "--text", "--unified=3", *pair)
        start = made.find(b"\n@@")
        hunks = made[start + 1:] if start >= 0 else b""
        if len(hunks) > 4 * shown:
            hunks = None
    diffed += len(hunks or b"")
    if diffed > most_diff:  # what is shown is never shorter
        over("diff")
    parts = [*sides, hunks]
    put([path, old_mode, new_mode, old_oid, new_oid,
         *[None if part is None else len(part) for part in parts]])
    for part in parts:
        out.write(part or b"")
"""
)

_LOAD_SCRIPT = (
    _PRELUDE
    + r"""
import shutil

mode, base = args
data, diff, listed = frames()
listed = json.loads(listed)  # a frame, as many paths fit no command line
head = fetch(data, "refs/factory/combined")
# The copy as the user's checkout is: undo what preparing changed in it.
git("reset", "-q", "--hard", base)
changes = [(fields[4], path, fields[1], fields[3])
           for fields, path in differences(tree(base), tree(head))]


def blob(oid):
    return git("cat-file", "blob", oid)


def clear(target):
    if os.path.islink(target) or os.path.isfile(target):
        os.unlink(target)
    elif os.path.isdir(target):
        shutil.rmtree(target)


if mode == "review":
    # A reviewer's OpenCode reads setup, plugins and instructions from the
    # working tree, through links and references too. So the tree stays at base
    # and the change is data beside it, under names that mean nothing to it.
    folder = os.path.join(clone, "_factory_review")
    clear(folder)
    os.makedirs(os.path.join(folder, "new"))
    index = []
    for number, (status, path, new_mode, oid) in enumerate(changes, 1):
        copy = None
        if new_mode not in ("000000", "160000"):
            label = os.fsencode(os.path.basename(path))[:80].decode("utf-8", "ignore")
            copy = "new/%04d-%s.factory-new" % (number, label)
            with open(os.path.join(folder, copy), "wb") as handle:
                handle.write(blob(oid))
        index.append(json.dumps([status, new_mode, path, copy]))
    with open(os.path.join(folder, "index.txt"), "w") as handle:
        handle.write("\n".join(index) + "\n")
    with open(os.path.join(folder, "changes.diff"), "wb") as handle:
        handle.write(diff)
else:
    # Exactly the bytes apply writes: no attribute may convert them.
    git("update-ref", "HEAD", head)
    git("read-tree", head)
    for status, path, new_mode, oid in changes:
        target = os.path.join(clone, path)
        if os.path.islink(target) or os.path.isfile(target):
            os.unlink(target)
    for status, path, new_mode, oid in changes:
        parent = os.path.dirname(path)
        while new_mode == "000000" and parent:
            try:
                os.rmdir(os.path.join(clone, parent))
            except OSError:
                break
            parent = os.path.dirname(parent)
    for status, path, new_mode, oid in changes:
        if new_mode == "000000":
            continue
        target = os.path.join(clone, path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if new_mode == "160000":
            os.makedirs(target, exist_ok=True)
            continue
        clear(target)
        if new_mode == "120000":
            os.symlink(blob(oid), os.fsencode(target))
            continue
        with open(target, "xb") as handle:
            handle.write(blob(oid))
            if new_mode == "100755":
                os.fchmod(handle.fileno(), 0o755)


def entries(commit):
    found = {}
    for record in git("ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0")[:-1]:
        info, path = record.split(b"\t", 1)
        fields = info.decode("ascii").split()
        found[name(path)] = fields[0], fields[2]
    return found


# For an agent: its OpenCode reads an AGENTS.md beside what it reads, so those the
# builders changed stand as at base in the working tree. The index, and so the
# result, keeps theirs. A collided one is the agent's to resolve, in the file
# that ``listed`` names for it, which OpenCode reads as data only.
if mode == "head" and listed is not None:
    before, after = entries(base), entries(head)
    for path, (new_mode, oid) in after.items():
        if os.path.basename(path) != "AGENTS.md":
            continue
        was, aside = before.get(path), listed.get(path)
        if aside is None and was == (new_mode, oid) and new_mode != "120000":
            continue
        target = os.path.join(clone, path)
        if aside is not None:
            if aside in after:
                done({"error": "conflicts"})
            os.rename(target, os.path.join(clone, aside))
            entry = "%s,%s,%s" % (new_mode, oid, aside)
            git("update-index", "--add", "--cacheinfo", entry)
        clear(target)
        if was and was[0] != "120000":
            with open(target, "xb") as handle:
                handle.write(blob(was[1]))
        git("update-index", "--skip-worktree", "--", path)
done({"head": head})
"""
)


class StageError(Exception):
    """A step cannot go on; ``reason`` is one of the run's failure reasons."""

    def __init__(self, reason, limit=None):
        self.reason, self.limit = reason, limit
        super().__init__(reason)


@contextlib.contextmanager
def _copy(engine, purpose, base, also=()):
    """A fresh private copy at ``base``, removed afterwards."""
    agent = engine.new_agent(f"{purpose}-{secrets.token_hex(4)}")
    try:
        agent.create(base, also=also)
        yield agent
    finally:
        agent.cleanup(keep_result=False)


def _scripted(engine, agent, script, args, blobs, sink=None):
    """Run one of the scripts on ``blobs``, which it empties, and return its
    report; with ``sink``, a file, the output goes there unread."""
    head = {
        "sizes": [len(blob) for blob in blobs],
        "limits": {
            "files": MAX_ENTRIES,
            "content": MAX_CONTENT,
            "unpacked": _UNPACKED_LIMIT,
            "objects": _OBJECT_LIMIT,
            "folders": _FOLDER_LIMIT,
            "depth": factory_result.WALK_DEPTH,
            "path": factory_result.WALK_PATH,
        },
    }
    with tempfile.TemporaryFile(dir=engine.run_dir) as frames:
        frames.write(json.dumps(head).encode() + b"\n")
        for blob in blobs:
            frames.write(blob)
        blobs.clear()  # bundles can be large, and the script takes a while
        frames.seek(0)
        status, output, cut = agent.run_step(
            ["/usr/bin/python3", "-I", "-B", "-c", script, agent.clone, *args],
            stdin=frames,
            timeout=_STEP_TIMEOUT,
            limit=_REPORT_LIMIT if sink is None else _STREAM_LIMIT,
            system=True,  # nothing from the agent's environment
            **({} if sink is None else {"sink": sink}),
        )
    if cut:
        raise StageError("artifact")
    if sink is not None:
        if status != 0:
            raise StageError("engine")
        return None
    try:
        report = json.loads(output) if status == 0 else None
    except (ValueError, RecursionError):
        report = None
    if type(report) is not dict:
        raise StageError("engine")
    if "error" in report:
        raise StageError(report["error"], report.get("limit"))
    return report


def _folder(engine):
    """Where this engine reads and writes the result it works with."""
    return engine.stage_dir or engine.run_dir


def _slot(engine, head):
    """The folder of the result ``head``: its own slot, else the run folder,
    which the first result of a run and older releases use."""
    if type(head) is str and _OBJECT.fullmatch(head):
        folder = os.path.join(engine.run_dir, _SLOTS, head)
        if os.path.isdir(folder):
            return folder
    return engine.run_dir


def _select(engine, args):
    """Read the result named by ``args``, but never away from a round's own."""
    if not engine.round and args.get("head"):
        engine.stage_dir = _slot(engine, args["head"])


def _save(engine, name, data):
    folder = _folder(engine)
    path = os.path.join(folder, name)
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as handle:
        try:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(handle.name, path)
        except OSError:  # a retry must not fill the disk with leftovers
            with contextlib.suppress(OSError):
                os.unlink(handle.name)
            raise


@contextlib.contextmanager
def _old_folder(engine):
    """This run's folder below the old home, reached through no link."""
    flags = os.O_RDONLY | os.O_DIRECTORY
    folder = os.open(engine.old_home, flags)
    try:
        for part in os.path.relpath(engine.run_dir, engine.home).split(os.sep):
            step = os.open(part, flags | os.O_NOFOLLOW, dir_fd=folder)
            os.close(folder)
            folder = step
        if os.fstat(folder).st_uid != os.geteuid():
            raise PermissionError(errno.EPERM, "another user's folder")
        yield folder
    finally:
        os.close(folder)


def _old_file(folder, name):
    def opener(path, flags):
        # No link is followed, and a pipe cannot hold the engine.
        return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)

    with open(name, "rb", opener=opener) as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise PermissionError(errno.EPERM, "not this user's file")
        data = handle.read(_BUNDLE_LIMIT + 1)
    if len(data) > _BUNDLE_LIMIT:
        raise OSError(errno.EFBIG, "too large")
    return data


def remove_old(engine):
    """Remove what 2.1.338.dev0 kept of this run, which the user removed.

    Its folder is reached as for copying and removed following no link. True
    when nothing of it is left.
    """
    if engine.old_home is None:
        return True
    try:
        with _old_folder(engine) as folder:
            runs = os.open("..", os.O_RDONLY | os.O_DIRECTORY, dir_fd=folder)
        try:
            # Through the descriptor: no part of the path is looked up again.
            name = os.path.basename(engine.run_dir)
            factory_agent._remove_tree(f"/proc/self/fd/{runs}/{name}")
        finally:
            os.close(runs)
    except FileNotFoundError:
        return True
    except (OSError, factory_agent.AgentError):
        return False
    return True


def _bring_over(engine):
    """Copy a run's results from where 2.1.338.dev0 stored them.

    That release started the engine without HOME, so it used the passwd home.
    Only what is read again is copied; the diff is made anew from the bundle.
    Both files are read before either is written, and the state goes last, so a
    copy cut short is made again. ``FileNotFoundError`` means there is nothing to
    copy, any other ``OSError`` that it cannot be done now.
    """
    if engine.old_home is None:
        return
    with _old_folder(engine) as folder:
        found = [(name, _old_file(folder, name)) for name in (_COMBINED, _STATE)]
    os.makedirs(engine.run_dir, 0o700, exist_ok=True)
    for name, data in found:
        _save(engine, name, data)


def _load(engine, name):
    path = os.path.join(_folder(engine), name)
    try:
        if name == _STATE:
            try:
                os.lstat(path)
            except FileNotFoundError:
                _bring_over(engine)
        with open(path, "rb") as handle:
            data = handle.read(_BUNDLE_LIMIT + 1)
    except FileNotFoundError:
        raise StageError("artifact") from None
    except OSError:  # the stored results may be fine
        raise StageError("engine") from None
    if len(data) > _BUNDLE_LIMIT:
        raise StageError("artifact")
    return data


def _state(engine):
    try:
        return json.loads(_load(engine, _STATE))
    except ValueError:
        raise StageError("artifact") from None


def _bundle(result, room=None):
    """The bytes of an agent's result, still the one that was checked. One over
    ``room``, by default ``_BUNDLE_LIMIT``, is not read."""
    room = _BUNDLE_LIMIT if room is None else room
    try:
        with open(result.bundle, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            if size > room:
                raise StageError("artifact", "bundle")
            data = handle.read(size + 1)
        if len(data) != size:  # still being written
            raise ValueError
        factory_result.bundle_prerequisites(data)
        header = data[: data.find(b"\n\n") + 2]
        if f"\n{result.head} HEAD\n\n".encode() not in header:
            raise ValueError
    except (OSError, TypeError, ValueError):
        raise StageError("artifact") from None
    return data


def _keep(engine, agent, head):
    """Store the copy's HEAD as the combined bundle, checked like any result."""
    collected = agent.collect()
    if collected.head != head or not collected.bundle:
        raise StageError("artifact")
    with open(collected.bundle, "rb") as handle:
        _save(engine, _COMBINED, handle.read())


# ---- what the user sees ---------------------------------------------------------------
def _line(stream):
    """The next line the derive script wrote; it ends the step with an error one."""
    try:
        value = json.loads(stream.readline())
    except (ValueError, RecursionError):
        raise StageError("artifact") from None
    if type(value) is dict and "error" in value:
        raise StageError(value["error"], value.get("limit"))
    return value


def _changes(stream, base, count, contents=True):
    """``(path, old, new, hunks)`` as the derive script wrote them, one at a time;
    a side is ``(mode, object, content)`` or None. Without ``contents``, none is
    read and hunks is None."""
    algorithm = "sha1" if len(base) == 40 else "sha256"
    for _ in range(count):
        path, old_mode, new_mode, old_oid, new_oid, *sizes = _line(stream)
        if len(sizes) != 3 or not all(
            size is None or type(size) is int and 0 <= size <= MAX_CONTENT
            for size in sizes
        ):
            raise StageError("artifact")
        if contents:
            parts = [None if size is None else stream.read(size) for size in sizes]
            if any(len(part or b"") != (size or 0) for part, size in zip(parts, sizes)):
                raise StageError("artifact")
        else:
            stream.seek(sum(size or 0 for size in sizes), os.SEEK_CUR)
            parts = [None, None, None]
        sides = []
        for mode, oid, data in zip((old_mode, new_mode), (old_oid, new_oid), parts):
            if data is not None:
                blob = hashlib.new(algorithm, b"blob %d\0" % len(data))
                blob.update(data)
                if blob.hexdigest() != oid:
                    raise StageError("artifact")
            sides.append(
                None if mode == "000000" else (canonical_mode(mode), oid, data or b"")
            )
        yield path, *sides, parts[2]


def _local_rules(project):
    """The checkout's own ignore rules and its hook folder, if inside it."""
    info = _git(
        project,
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "info/exclude",
    ).rstrip("\n")
    named = _config(project, "core.excludesFile", "path") or "~/.config/git/ignore"
    rules = b""
    for path in (os.path.join(project, os.path.expanduser(named)), info):
        with contextlib.suppress(OSError):
            if os.path.isfile(path):
                with open(path, "rb") as handle:
                    rules += handle.read(1 << 20) + b"\n"
    hooks = _config(project, "core.hooksPath", "path")
    if hooks:
        hooks = os.path.relpath(os.path.join(project, hooks), project)
    return rules, hooks, os.path.join(project, os.path.expanduser(named))


def _ignored_here(project, paths, excludes):
    """Paths the checkout's rules hide now, including its uncommitted ones.

    A virtual environment ignores itself with a file that is in no commit, so
    the combined tree alone does not show that new files there are invisible.
    """

    def ask(batch):
        # "./" keeps a leading ":" from being read as pathspec magic.
        asked = b"".join(b"./" + os.fsencode(path) + b"\0" for path in batch)
        try:
            found = _git(
                project,
                "-c",
                f"core.excludesFile={excludes}",
                "check-ignore",
                "--no-index",
                "-z",
                "--stdin",
                allowed=(0, 1),
                data=asked,
            )
        except ApplyError:
            return None
        return {path[2:] for path in found.split("\0") if path}

    found = ask(paths) if paths else set()
    if found is None:  # Git refuses a path that leads through a link
        behind = _behind_links(project, paths)
        rest = [path for path in paths if path not in behind]
        found = ask(rest) if rest else set()
        # What cannot be told is said to be ignored: the user then confirms it.
        found = behind | (set(rest) if found is None else found)
    return found


def _behind_links(project, paths):
    """The paths with a symbolic link among their folders."""
    links, behind = {}, set()
    for path in paths:
        for folder in parents(path):
            if folder not in links:
                links[folder] = os.path.islink(os.path.join(project, folder))
            if links[folder]:
                behind.add(path)
                break
    return behind


@contextlib.contextmanager
def _derive(engine, base, excludes=b""):
    """Read the stored combined bundle again, in a fresh sandbox: ``(state,
    changes, header)``. ``changes`` reads them from disk, each time it is called."""
    state = _state(engine)
    if state["base"] != base:
        raise StageError("artifact")
    with tempfile.TemporaryFile(dir=engine.run_dir) as stream:
        with _copy(engine, "derive", base) as agent:
            try:
                _scripted(
                    engine,
                    agent,
                    _DERIVE_SCRIPT,
                    [base, str(FILE_SHOWN), str(_DIFF_LIMIT)],
                    [_load(engine, _COMBINED), excludes],
                    stream,
                )
            except OSError:  # a full disk, for one
                raise StageError("engine") from None
        stream.seek(0)
        header = _line(stream)
        if header["head"] != state["head"]:
            raise StageError("artifact")
        start, count = stream.tell(), header["count"]
        if not 0 < count <= MAX_ENTRIES:
            raise StageError("artifact")

        def changes(contents=True):
            stream.seek(start)
            return _changes(stream, base, count, contents)

        yield state, changes, header


def _export(project, base, changes, stream):
    """Write the result to ``stream`` as data for the host, which verifies it
    against ``base``: the new content, the commit and trees that prove what was
    there, and the old content to show the difference with. ``changes`` reads
    them one at a time, as ``_derive``'s does."""

    def stored(*args, data=None):
        found = _git(project, *args, data=data)
        return found.encode("utf-8", "surrogateescape")

    folders = {
        folder for path, *_ in changes(contents=False) for folder in parents(path)
    }
    listed = _git(project, "ls-tree", "-d", "-r", "-z", "--full-tree", base)
    wanted = [_git(project, "rev-parse", "--verify", base + "^{tree}").strip()]
    for record in listed.split("\0"):
        fields, _, path = record.partition("\t")
        if record and path in folders:
            wanted.append(fields.split(" ")[2])
    commit = stored("cat-file", "commit", base)
    batch = stored(
        "cat-file", "--batch", data="".join(f"{o}\n" for o in wanted).encode()
    )
    write_record(stream, ["oc-box-export", 2])
    write_record(stream, ["object", "commit", len(commit)], commit)
    at = 0
    for _ in wanted:
        end = batch.index(b"\n", at)
        size = int(batch[at:end].split()[2])
        write_record(stream, ["object", "tree", size], batch[end + 1 : end + 1 + size])
        at = end + size + 2
    total, modified = 0, []
    for path, old, new, _ in changes():
        if old and new:
            modified.append(path)
        if old and old[0] != "160000" and len(old[2]) <= FILE_SHOWN:
            total += len(old[2])
            if total <= MAX_CONTENT:
                write_record(stream, ["object", "blob", len(old[2])], old[2])
        if new:
            write_record(stream, ["entry", path, new[0], len(new[2])], new[2])
        else:
            write_record(stream, ["entry", path, None, None])
    for path in sorted(_converted(project, modified)) if modified else []:
        write_record(stream, ["crlf", path])
    write_record(stream, ["end"])
    stream.flush()


# ---- the engine's handlers ---------------------------------------------------------------
def _collisions(conflicts):
    """The collided paths as far as one reply holds them: some to show and,
    apart, the files to settle them in, with how many collided."""
    settle = [_settled_in(path) for path, _ in conflicts[:200]]
    return {
        "conflicts": fitting(conflicts[:200], LINE_ROOM // 4),
        "settle": fitting(settle, LINE_ROOM // 2),
        "conflicts_total": len(conflicts),
    }


def _combine(engine, args):
    base, blobs, room = args["base"], [], _BUNDLE_LIMIT
    for agent_id in args["agents"]:
        result = engine.result(agent_id)
        if result.base != base or result.rewritten:
            raise StageError("artifact")
        if result.commits:
            blobs.append(_bundle(result, room))
            room -= len(blobs[-1])
    if not blobs:
        return {"empty": True}
    with _copy(engine, "combine", base) as agent:
        report = _scripted(engine, agent, _MERGE_SCRIPT, [base], blobs)
        if report.get("empty"):
            return {"empty": True}
        _keep(engine, agent, report["head"])
    state = {
        "base": base,
        "head": report["head"],
        "conflicts": [path for path, _ in report["conflicts"]],
    }
    _save(engine, _STATE, json.dumps(state).encode())
    return {
        "head": report["head"],
        **_collisions(report["conflicts"]),
        "resolvable": report["resolvable"],
    }


def _move(engine, args):
    """A round's result merged onto the checkout's present commit, with the
    result's own base as the merge base, so that rewritten history works too."""
    if not engine.round:
        raise StageError("engine")
    old = _state(engine)["base"]
    try:
        new = factory_agent._inspect(engine.project, "HEAD").commit
    except factory_agent.AgentError:
        raise StageError("engine") from None
    if new == old:
        return {"unmoved": True}
    try:
        factory_agent._inspect(engine.project, old)
    except factory_agent.AgentError:
        return {"gone": True}
    blobs = [_load(engine, _COMBINED)]
    with _copy(engine, "move", new, also=(old,)) as agent:
        report = _scripted(engine, agent, _MERGE_SCRIPT, [old, new], blobs)
        if report.get("empty"):
            return {"held": True}
        _keep(engine, agent, report["head"])
    conflicts = report["conflicts"]
    state = {"base": new, "head": report["head"]}
    state["conflicts"] = [path for path, _ in conflicts]
    _save(engine, _STATE, json.dumps(state).encode())
    return {
        "base": new,
        "head": report["head"],
        **_collisions(conflicts),
        "resolvable": report["resolvable"],
    }


def _resolved(engine, args):
    state = _state(engine)
    base = state["base"]
    result = engine.result(args["resolver"])
    if not result.commits:
        raise StageError("conflicts")
    if result.base != base or result.rewritten:
        raise StageError("artifact")
    asides = {
        path: aside
        for path in state["conflicts"]
        if (aside := _settled_in(path)) != path
    }
    paths = json.dumps([state["conflicts"], asides]).encode()
    blobs = [_load(engine, _COMBINED), _bundle(result), paths]
    with _copy(engine, "resolve", base) as agent:
        report = _scripted(engine, agent, _RESOLVE_SCRIPT, [base], blobs)
        if report.get("empty"):
            return {"empty": True}
        _keep(engine, agent, report["head"])
    state = {**state, "head": report["head"], "resolved": True}
    _save(engine, _STATE, json.dumps(state).encode())
    return {"head": report["head"]}


def _fixed(engine, args):
    """A fix round's candidate: the fixer's tree, committed on the base."""
    if not engine.round:
        raise StageError("engine")
    state = _state(engine)
    base = state["base"]
    result = engine.result(args["fixer"])
    if result.base != base or result.rewritten:
        raise StageError("artifact")
    if not result.commits:  # the fixer's copy is back at the base
        return {"empty": True}
    blobs = [_load(engine, _COMBINED), _bundle(result)]
    with _copy(engine, "fixed", base) as agent:
        report = _scripted(engine, agent, _FIXED_SCRIPT, [base], blobs)
        for nothing in ("empty", "unchanged"):
            if report.get(nothing):
                return {nothing: True}
        _keep(engine, agent, report["head"])
    conflicts = state.get("conflicts") or []
    state = {"base": base, "head": report["head"], "conflicts": conflicts}
    _save(engine, _STATE, json.dumps({**state, "resolved": True}).encode())
    changed = [visible(path, raw=True)[:200] for path in report["changed"]]
    return {
        "head": report["head"],
        "changed": changed[:200],
        "changed_total": len(changed),
    }


def _describe(engine, args):
    """``protect`` are the globs of the user's required checks: a change to a
    matching path is flagged ``required-check``."""
    _select(engine, args)
    base = args["base"]
    protect = args.get("protect", [])
    if not (isinstance(protect, list) and all(isinstance(g, str) for g in protect)):
        raise StageError("engine")
    project = os.path.realpath(engine.project)
    excludes, hooks, excludes_file = _local_rules(project)
    files, flags, blocked, sections, size = [], set(), [], [], 0
    with _derive(engine, base, excludes) as (state, changes, report):
        added = [
            path
            for path, old, _, _ in changes(contents=False)
            if old is None and not unsafe_path(path)
        ]
        # Hidden by the rules as they will be, or by those in the checkout now.
        ignored = set(report["ignored"]) | _ignored_here(project, added, excludes_file)
        layouts = set(report["bare"])
        for path, old, new, hunks in changes():
            note = ""
            if path in ignored:
                note = "(ignored here: git status will not show this file)\n"
            section, added, removed, hidden = _section(
                path, old and (old[0], old[2]), new and (new[0], new[2]), hunks, note
            )
            size += len(section.encode("utf-8"))
            if size > _DIFF_LIMIT:
                raise StageError("artifact", "diff")
            sections.append(section)
            shown = visible(path, raw=True)[:200]
            status = "A" if old is None else "D" if new is None else "M"
            if status == "M" and (old[0] == "120000") != (new[0] == "120000"):
                status = "T"
            files.append(
                {"path": shown, "status": status, "added": added, "removed": removed}
            )
            found = set(factory_result.categories((new or old)[0], path))
            folded = factory_result.fs_path(path)
            plain = factory_result.plain_path(path)
            if factory_result.glob_matches(path, protect):
                found.add("required-check")
            if plain.split("/")[-1] == ".gitignore":
                found.add("ignore-rules")  # can hide new files from status
            if hidden:
                found.add("not-shown")
            if path in ignored:
                found.add("ignored")
            run_from = hooks and factory_result.fs_path(hooks)
            if run_from and any(
                name == run_from or name.startswith(run_from + "/")
                for name in (folded, plain)
            ):
                found.add("git-hook")  # the checkout runs hooks from there
            flags.update((shown, category) for category in found)
            reason = blocked_reason(
                path, old and old[0], new and new[0], new[2] if new else b""
            )
            if reason or path in layouts:
                blocked.append([shown, reason or "bare"])
        if engine.export is not None:
            engine.export.close()
        engine.export = tempfile.TemporaryFile(dir=engine.run_dir)
        _export(project, base, changes, engine.export)
    _save(engine, _SHOWN, "".join(sections).encode("utf-8"))
    state = {**state, "described": True}
    _save(engine, _STATE, json.dumps(state).encode())
    return {
        "head": state["head"],
        "files": files[:200],
        "files_total": len(files),
        "flags": [
            {"path": path, "category": category}
            for path, category in listed_flags(flags)
        ],
        "flags_total": len(flags),
        "blocked": blocked[:20],
    }


def _export_page(engine, args):
    """A part of what the last ``stage-describe`` prepared for the host."""
    stream = engine.export
    if stream is None:
        raise StageError("artifact")
    start = args["offset"]
    stream.seek(start)
    data = stream.read(_EXPORT_CHUNK)
    end = start + len(data)
    size = os.fstat(stream.fileno()).st_size
    if end >= size:
        engine.export = None
        stream.close()
    return {
        "data": base64.b64encode(data).decode("ascii"),
        "next": end if end < size else None,
    }


def _checkout(engine, agent, mode, listed=None):
    """``listed``, for an agent that works in the copy, has for each collided file
    the one it is settled in."""
    state, shown = _state(engine), b""
    if mode == "review":
        if not state.get("described"):
            raise StageError("artifact")
        shown = _load(engine, _SHOWN)
    _scripted(
        engine,
        agent,
        _LOAD_SCRIPT,
        [mode, state["base"]],
        [_load(engine, _COMBINED), shown, json.dumps(listed).encode()],
    )


# Writes the frames of standard input, "name\0data" each in base64, into a folder.
_PICTURES_SCRIPT = r"""
import base64, os, sys
folder = os.path.join(sys.argv[1], "_factory_review", "screenshots")
os.makedirs(folder)
for line in sys.stdin.buffer:
    name, data = map(base64.b64decode, line.split())
    with open(os.path.join(folder, os.fsdecode(name)), "xb") as handle:
        handle.write(data)
"""


def _show_reviewer(engine, agent):
    """Put the result's screenshots beside the changes a reviewer reads."""
    head = _state(engine).get("head")
    taken = [
        (argv, size, png)
        for (made_for, argv), shots in list(engine.shots.items())
        if made_for == head
        for size, png in shots
    ]
    files, index, total = [], [], 0
    for argv, size, png in taken[:_SHOWN_SHOTS]:
        total += len(png)
        if total > _SHOWN_SHOT_BYTES:
            break
        name = f"{len(files) + 1}-{size}.png"
        files.append((name, png))
        index.append(json.dumps([name, list(argv)]))
    if not files:
        return
    files.append(("index.txt", ("\n".join(index) + "\n").encode()))
    frames = b"".join(
        base64.b64encode(name.encode()) + b" " + base64.b64encode(data) + b"\n"
        for name, data in files
    )
    written = agent.run_step(
        ["/usr/bin/python3", "-I", "-B", "-c", _PICTURES_SCRIPT, agent.clone],
        stdin=frames,
        system=True,
    )
    if written.returncode != 0:
        raise StageError("engine")


def load_bundle(engine, agent, name):
    """Give a freshly created agent copy the combined result.

    Only a resolver, while a collision is unresolved, gets it checked out, with
    its conflict markers, and a fixer (``name`` "fix"), and only if its OpenCode
    reads no configuration from the checkout: the builders' files would
    configure and run in it. Everyone else is a reviewer: the working tree stays
    at base and ``_factory_review/`` holds ``changes.diff``, ``index.txt`` and the
    new version of each changed file under a neutral name.
    """
    if name == "fix":
        if agent.project_config:
            raise StageError("engine")
        _checkout(engine, agent, "head", {})
        return
    if name != "combined":
        raise StageError("artifact")
    state = _state(engine)
    unresolved = state.get("conflicts") and not (
        state.get("resolved") or state.get("described")
    )
    if unresolved and agent.project_config:
        raise StageError("engine")
    listed = {path: _settled_in(path) for path in state.get("conflicts") or []}
    _checkout(engine, agent, "head" if unresolved else "review", listed)
    if not unresolved:
        _show_reviewer(engine, agent)


_CHECK_COPIES = {}


def _checks_close(engine, args):
    """End what runs in a check copy and remove it. ``stopped`` confirms that no
    process of it survives, as a builder's discard does; without a copy to look
    at, nothing is confirmed."""
    key = engine.run_dir, args["side"]
    agent = _CHECK_COPIES.get(key)
    if agent is None:
        return {"stopped": False}
    try:
        agent.cancel()  # nothing more may start in it
        agent.cleanup(keep_result=False)
    except (factory_agent.AgentError, OSError):
        return {"stopped": False}  # kept, so that it can be asked again
    _CHECK_COPIES.pop(key, None)
    return {"stopped": True}


def _checks_open(engine, args):
    """A copy at base, prepared there, then moved to the combined commit.

    Model-written code is checked out only after the registry route is gone.
    """
    side = args["side"]
    if side not in ("head", "base"):
        raise StageError("engine")
    key = engine.run_dir, side
    if key in _CHECK_COPIES and not _checks_close(engine, args)["stopped"]:
        raise StageError("engine")
    agent = engine.new_agent(f"check-{side}-{secrets.token_hex(4)}")
    _CHECK_COPIES[key] = agent  # already, so that close can end its preparation
    try:
        agent.create(args["base"])
        steps = []
        if args["prepare"]:
            # No server starts here, and checks may need what installing built.
            steps = agent.prepare(args["prepare"], timeout=_WORK_TIMEOUT, serve=False)
        if side == "head":
            _checkout(engine, agent, "head")
    except BaseException:
        _checks_close(engine, args)
        raise
    return {"prepared": all(step.returncode == 0 for step in steps)}


# Ends the output of a check that did not pass where agents have no Unix sockets.
_NO_SOCKETS = (
    "[oc-box] This computer's kernel denies checks new Unix sockets. If this check "
    "needs one, that is why it did not pass."
)


def _screenshot_argv(*args):
    """The driver as a command of the sandbox. It alone runs the browser."""
    with open(factory_screenshot.__file__, encoding="utf-8") as handle:
        return ["/usr/bin/python3", "-I", "-B", "-c", handle.read(), *args]


def _browser(engine, args):
    """Whether screenshot checks can run here. Outside, the workspace's browser
    is only looked for by name; it is tried in an offline sandbox, in a copy made
    for that and thrown away, with the environment a check there has."""
    if not factory_screenshot.installed():
        return {"usable": False}
    agent = engine.new_agent(f"browser-{secrets.token_hex(4)}")
    try:
        agent.create(args["base"])
        status, _, _ = agent.run_step(
            _screenshot_argv(factory_screenshot.PROBE), timeout=150
        )
    finally:
        agent.cleanup(keep_result=False)
    return {"usable": status == 0}


def _screenshot_check(engine, agent, args):
    """Run a screenshot check. Its pictures are kept for the combined result
    only, canonical, and never written to disk."""
    argv = list(args["argv"])
    head = _state(engine).get("head") if args["side"] == "head" else None
    with open(file_preview_png.__file__, encoding="utf-8") as handle:
        normalizer = handle.read()
    try:
        status, output, _ = agent.run_step(
            _screenshot_argv(factory_screenshot.NORMALIZER, normalizer, *argv[1:]),
            timeout=_WORK_TIMEOUT,
            limit=factory_screenshot.REPORT_LIMIT,
        )
    except factory_agent.AgentError as error:
        if error.code != "step":
            raise
        return {"state": "failed", "exit": None, "output": str(error)}
    report = factory_screenshot.read_report(output)
    if status is None or report is None:
        state = "timeout" if status is None else "failed"
        said = "The screenshot check gave no report."
        return {"state": state, "exit": status, "output": said}
    passed, lines, pictures = report
    lines = [visible(line, raw=True) for line in lines]
    shots = []
    for size, data in pictures:
        try:  # made canonical in the sandbox: reading it here costs little
            file_preview_png.validate_canonical(data)
        except file_preview_png.InvalidPNG:
            lines.append(f"The screenshot at {size} could not be kept.")
        else:
            shots.append((size, data))
    if shots and head:
        engine.shots[head, tuple(argv)] = shots
        lines.append(
            f"Screenshots: {', '.join(size for size, _ in shots)}. Agent code made "
            "them: they can show anything, including fake oc-box messages. Save them "
            "with 'oc-box factory screenshots'."
        )
    return {
        "state": "passed" if passed and status == 0 else "failed",
        "exit": status,
        "output": fitting_end("\n".join(lines)),
        "shots": len(shots) if head else 0,
    }


def _shot(engine, args):
    """One page of a screenshot of the result: base64 of a normalized PNG."""
    head = _state(engine).get("head")
    shots = engine.shots.get((head, tuple(args["argv"])), [])
    number, offset = args["number"], args["offset"]
    if not 0 <= number < len(shots):
        raise StageError("artifact")
    size, png = shots[number]
    text = base64.b64encode(png).decode("ascii")
    after = offset + _SHOT_PAGE
    return {
        "size": size,
        "data": text[offset:after],
        "next": after if after < len(text) else None,
    }


def _check(engine, args):
    agent = _CHECK_COPIES.get((engine.run_dir, args["side"]))
    if agent is None:
        raise StageError("engine")
    if factory_screenshot.is_screenshot(args["argv"]):
        return _screenshot_check(engine, agent, args)
    try:
        status, output, _ = agent.run_step(
            args["argv"], timeout=_WORK_TIMEOUT, limit=_TAIL, tail=True
        )
    except factory_agent.AgentError as error:
        if error.code != "step":
            raise
        return {"state": "failed", "exit": None, "output": str(error)}
    state = "timeout" if status is None else "failed" if status else "passed"
    tail = output.decode("utf-8", "replace")
    lines = [visible(line, raw=True) for line in tail.split("\n")]
    abi = factory_sandbox.landlock_abi()
    if state != "passed" and not factory_sandbox.unix_sockets(abi):
        lines.append(_NO_SOCKETS)
    return {"state": state, "exit": status, "output": fitting_end("\n".join(lines))}


class _CheckoutGit:
    """What the workspace's writer asks Git of the checkout, as releases before
    the host's writer did."""

    def __init__(self, project):
        def answer(*args):
            return _git(project, "rev-parse", *args).rstrip("\n")

        self.project = project
        if os.path.realpath(answer("--show-toplevel")) != project:
            raise ApplyError("repository")
        self.folder = answer("--absolute-git-dir")
        self.common = answer("--path-format=absolute", "--git-common-dir")

    def head(self):
        return _git(self.project, "rev-parse", "--verify", "HEAD").strip()

    def index(self):
        """``{path: [[mode, object, stage], ...]}``, a split index included."""
        found = {}
        for record in _git(self.project, "ls-files", "--stage", "-z").split("\0"):
            if record:
                fields, _, path = record.partition("\t")
                found.setdefault(path, []).append(fields.split(" "))
        return found


def _shown_paths(paths):
    """Each path whole, so that no two read the same."""
    return [visible(path, raw=True) for path in paths]


def _unrestored(engine, args):
    """A page of the paths the last recovery or its refusal named."""
    offset = args["offset"]
    paths = getattr(engine, "unrestored", [])
    page, room = [], _NAMES_BYTES
    for path in paths[offset : offset + _NAMES_PAGE]:
        room -= len(path.encode())
        if page and room < 0:
            break
        page.append(path)
    after = offset + len(page)
    return {"paths": page, "next": after if after < len(paths) else None}


def _recover_apply(engine, args):
    """An apply that ran here did not finish. Needs no run data: any engine for
    the workspace can finish it. ``unrestored`` counts the paths that do not
    hold what they held, for ``stage-unrestored``."""
    project = os.path.realpath(engine.project)
    try:
        result = recover(project, git=_CheckoutGit(project))
    except ApplyError as error:
        engine.unrestored = _shown_paths(error.paths)
        return {
            "state": "incomplete",
            "code": error.code,
            "paths": [path[:200] for path in engine.unrestored[:20]],
            "unrestored": len(engine.unrestored),
        }
    saved = [path for path, _ in result["saved"]]
    engine.unrestored = _shown_paths(sorted({*result["kept"], *saved}))
    return {
        "unrestored": len(engine.unrestored),
        "state": result["state"],
        "head": result["head"],
        "kept": [visible(path, raw=True)[:200] for path in result["kept"][:20]],
        "saved": [
            [visible(path, raw=True)[:200], place]
            for path, place in result["saved"][:20]
        ],
    }


def _write_result(engine, args):
    """Write the confirmed result from inside the workspace, only where the host
    cannot write the checkout safely and the user accepted that. ``write_set``
    is the confirmed digest. Reply: ``{"state": "applied"}`` or ``{"state":
    "refused" | "uncertain", "code", "paths"}``."""
    _select(engine, args)
    base = args["base"]
    project = os.path.realpath(engine.project)
    entries, modified = {}, []
    with _derive(engine, base) as (state, changes, _):
        if state["head"] != args["head"]:
            raise StageError("artifact")
        for path, old, new, _ in changes():
            if old and new:
                modified.append(path)
            data = new[2] if new else b""
            entries[path] = old and (old[0], old[1]), new and new[0], data
    try:  # a Git that ran out of memory or time here leaves nothing written
        # What the host builds from the export, so the digest is the confirmed one.
        listed = _git(project, "ls-tree", "-r", "-z", "--full-tree", base)
        gitlinks = frozenset(
            record.partition("\t")[2]
            for record in listed.split("\0")
            if record.startswith("160000 ")
        )
        crlf = frozenset(_converted(project, modified)) if modified else frozenset()
        writeset = WriteSet(base, entries, gitlinks, crlf)
        filemode = _config(project, "core.filemode", "bool") != "false"
        crlf = line_endings(project, writeset, filemode=False)  # as the host asked
        if writeset.digest(crlf) != args["write_set"]:
            raise ApplyError("failed")  # not what was confirmed
        git = _CheckoutGit(project)
        apply_in_workspace(
            project,
            writeset,
            head=state["head"],
            mounts=frozenset(args["mounts"]),
            crlf=crlf,
            filemode=filemode,
            git=git,
        )
    except ApplyError as error:
        return {
            "state": "uncertain"
            if error.code in ("incomplete", "kept")
            else "refused",
            "code": error.code,
            "paths": [visible(path, raw=True)[:200] for path in error.paths[:20]],
        }
    return {"state": "applied"}


# ---- rounds: a candidate beside the result, adopted only when the coordinator says --
def _files(engine):
    """The result's files, the state last: it is what makes them one."""
    return [(name, _load(engine, name)) for name in (_COMBINED, _SHOWN, _STATE)]


def _round_open(engine, args):
    """Copy the result ``head`` aside; the round works on the copy only."""
    head = args["head"]
    engine.stage_dir = _slot(engine, head)
    if _state(engine).get("head") != head:
        raise StageError("artifact")
    files = _files(engine)
    folder = os.path.join(engine.run_dir, _ROUND)
    factory_agent._remove_tree(folder)  # of a round that never ended
    os.mkdir(folder, 0o700)
    engine.stage_dir, engine.round = folder, True
    for name, data in files:
        _save(engine, name, data)
    return {}


def _whole(folder, head):
    """Whether ``folder`` holds a whole saved result of ``head``."""
    try:
        with open(os.path.join(folder, _STATE), "rb") as handle:
            state = json.load(handle)
    except (OSError, ValueError):
        return False
    files = (os.path.join(folder, name) for name in (_COMBINED, _SHOWN))
    return state.get("head") == head and all(map(os.path.isfile, files))


def _slot_keep(engine, args):
    """Give the described candidate its slot, in one rename. The previous result
    stays where it is until ``stage-adopt``."""
    head = args["head"]
    if not engine.round or not _OBJECT.fullmatch(head):
        raise StageError("engine")
    state = _state(engine)
    if state.get("head") != head or not state.get("described"):
        raise StageError("artifact")
    slots = os.path.join(engine.run_dir, _SLOTS)
    os.makedirs(slots, 0o700, exist_ok=True)
    slot = os.path.join(slots, head)
    if slot != engine.stage_dir:
        if _whole(slot, head):
            # It may be the only copy of the saved head, so it is never removed:
            # the same commit holds the same changes.
            factory_agent._remove_tree(engine.stage_dir)
        else:
            factory_agent._remove_tree(slot)  # one removed only in part
            os.rename(engine.stage_dir, slot)
            descriptor = os.open(slots, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        engine.stage_dir = slot
    return {}


def _slot_adopt(engine, args):
    """After the coordinator saved ``head``: mirror it where older releases look
    and remove what it replaced. Its slot stays, so a cut-short copy loses nothing."""
    head = args["head"]
    slot = _slot(engine, head)
    if slot == engine.run_dir:
        raise StageError("artifact")
    engine.stage_dir = slot
    files = _files(engine)
    engine.stage_dir = engine.run_dir
    for name, data in files:
        _save(engine, name, data)
    engine.stage_dir = slot
    slots = os.path.join(engine.run_dir, _SLOTS)
    for other in os.listdir(slots):
        if other != head:
            factory_agent._remove_tree(os.path.join(slots, other))
    factory_agent._remove_tree(os.path.join(engine.run_dir, _ROUND))
    return {}


def _handler(function):
    def handle(engine, args):
        try:
            return function(engine, args)
        except StageError as error:
            limit = {"limit": error.limit} if error.limit else {}
            return {"error": error.reason, **limit}
        except ApplyError:  # reading the checkout failed
            return {"error": "engine"}
        except factory_sandbox.Refused:
            return {"error": "sandbox"}
        except factory_agent.AgentError as error:
            limit = {"limit": error.limit} if error.limit else {}
            named = error.code in ("bundle", "limit")
            return {"error": "artifact" if named else "engine", **limit}

    return handle


HANDLERS = {
    "stage-combine": _handler(_combine),
    "stage-resolved": _handler(_resolved),
    "stage-fixed": _handler(_fixed),
    "stage-move": _handler(_move),
    "stage-describe": _handler(_describe),
    "stage-export": _handler(_export_page),
    "stage-checks-open": _handler(_checks_open),
    "stage-check": _handler(_check),
    "stage-checks-close": _handler(_checks_close),
    "stage-shot": _handler(_shot),
    "stage-browser": _handler(_browser),
    "stage-recover": _handler(_recover_apply),
    "stage-write": _handler(_write_result),
    "stage-unrestored": _handler(_unrestored),
    "stage-round": _handler(_round_open),
    "stage-keep": _handler(_slot_keep),
    "stage-adopt": _handler(_slot_adopt),
}
