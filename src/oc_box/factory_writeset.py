"""A Factory result as data: what a write set is, how the host verifies the
engine's export of it, and what is shown of it.

No file, process or Git access. The export comes from inside the workspace
container and is hostile: the new content is what will be shown and written, and
everything about the base commit is taken from Git objects this module hashes
itself, starting at the commit ID the caller already holds.
"""

import contextlib
import difflib
import hashlib
import itertools
import json
import os
import re
import unicodedata
from dataclasses import dataclass

if __package__:
    from . import factory_result
    from .factory_text import visible
else:
    import factory_result
    from factory_text import visible


# Of one result. The content limit counts the changed files before the changes,
# and apart from that after them.
MAX_ENTRIES = factory_result.MAX_ENTRIES
MAX_CONTENT = factory_result.MAX_CONTENT
MODES = ("100644", "100755", "120000", "160000")
_TREE = "40000"
OBJECT = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
_DEPTH_LIMIT = 64  # folders in one path
_PATH_BYTES = 2048
_NAME_BYTES = 255
OBJECT_LIMIT = 64 * 1024 * 1024  # the commit and trees of one export
# Both sides, the trees and a line for every entry and object.
EXPORT_LIMIT = 2 * MAX_CONTENT + OBJECT_LIMIT + 64 * 1024 * 1024
_EXPORT = ["oc-box-export", 2]  # the first record of an export
_HEADER = 32 * 1024  # one record's line, a path of the longest kind escaped
DIFF_LIMIT = 8 * 1024 * 1024
FILE_SHOWN = 1024 * 1024  # larger files are summed up
# Lines of the old side times lines of the new side that are still matched;
# above it the changed stretch is shown as removed and added whole.
_DIFF_CELLS = 25_000_000
_TOTAL_CELLS = 8 * _DIFF_CELLS  # over all files of one result


class ResultError(Exception):
    """The export is not a result this host can vouch for."""


# ---- paths and modes -------------------------------------------------------------
def parents(path):
    parts = path.split("/")
    return ["/".join(parts[:index]) for index in range(1, len(parts))]


def each_folder(paths):
    """``(index, depth, folder)`` once for every folder above the sorted
    ``paths``: those below one folder follow each other, so no name is kept."""
    before = ""
    for index, path in enumerate(paths):
        at, depth = path.find("/"), 1
        while at >= 0:
            if not before.startswith(path[: at + 1]):
                yield index, depth, path[:at]
            at, depth = path.find("/", at + 1), depth + 1
        before = path


def too_many_folders(paths):
    """Whether more folders lie above ``paths`` than a result may touch, counted
    as the stages do: each once, whether it is new or shares its tree with
    another. The paths must be safe: a very long one would take for ever."""
    most = factory_result.FOLDER_LIMIT
    folders = each_folder(sorted(paths))
    return next(itertools.islice(folders, most, None), None) is not None


def unsafe_path(path):
    """A path that must never be written, or that could mislead a reader."""
    try:
        if not path or len(path.encode("utf-8")) > _PATH_BYTES:
            return True
    except UnicodeError:
        return True
    parts = path.split("/")
    return len(parts) > _DEPTH_LIMIT or any(
        part in ("", ".", "..")
        or len(part.encode("utf-8")) > _NAME_BYTES
        # Also the spellings other filesystems read as "..", or as ".git".
        or factory_result.folded_name(part) in ("", ".", "..")
        or factory_result.fs_name(part) in (".git", "git~1")
        or any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in part)
        for part in parts
    )


def canonical_mode(mode):
    """A tree's mode as Git reads it: old releases of Git recorded files as
    100664, say, which is 100644 in the index and on checkout."""
    if mode.startswith("100"):
        return "100755" if int(mode, 8) & 0o100 else "100644"
    return mode


def link_target(path, data):
    """Path parts an in-tree relative link leads to, or None."""
    if len(data) > 4 * _PATH_BYTES:  # too long in any encoding, so not decoded
        return None
    try:
        target = data.decode("utf-8")
    except UnicodeError:
        return None
    if not target or target.startswith("/") or len(target) > _PATH_BYTES:
        return None
    parts, names = path.split("/")[:-1], []
    for part in target.split("/"):
        if part == "..":
            if names or not parts:
                return None
            parts.pop()
        elif part not in ("", "."):
            names.append(part)
    if not names or unsafe_path("/".join(names)):
        return None
    return parts + names, len(parts)


def blocked_reason(path, old_mode, new_mode, data):
    """Why apply would refuse this change whatever the checkout holds."""
    # The last is the host's mark of this workspace.
    if unsafe_path(path) or factory_result.plain_path(path) == ".oc-box-id":
        return "unsafe"
    name = factory_result.fs_name(path.split("/")[-1])
    if "160000" in (old_mode, new_mode) or name == ".gitmodules":
        return "submodule"
    if new_mode == "120000" and link_target(path, data) is None:
        return "symlink"
    return None


# ---- the write set ----------------------------------------------------------------
def digest(base, entries, crlf=()):
    """The identity a user approves: base, paths, modes and exact new content.

    ``entries`` is ``{path: (old, mode, data)}``; ``old`` is ``(mode, object)``.
    ``crlf`` are the paths written with CRLF in place of ``data``'s line endings.
    """
    rows = [
        [
            path,
            old and list(old),
            [mode, hashlib.sha256(data).hexdigest()] if mode else None,
        ]
        for path, (old, mode, data) in sorted(entries.items())
    ]
    named = ["oc-box-factory-apply-v1", base, rows, sorted(crlf)]
    text = json.dumps(named, separators=(",", ":"))
    return hashlib.sha256(text.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class WriteSet:
    """Verified changes to the commit ``base``. ``entries`` is ``{path: (old,
    mode, data)}``, ``mode`` None for a deletion. ``gitlinks`` are folders that
    are submodules at base. ``crlf`` is the workspace's hint of the paths Git
    checks out with CRLF: it only says which files to look at."""

    base: str
    entries: dict
    gitlinks: frozenset = frozenset()
    crlf: frozenset = frozenset()

    def digest(self, converted=frozenset()):
        """``converted`` are the paths apply would write with CRLF."""
        return digest(self.base, self.entries, converted)


def _object_id(algorithm, kind, content):
    hasher = hashlib.new(algorithm, b"%s %d\0" % (kind, len(content)))
    hasher.update(content)
    return hasher.hexdigest()


class _Base:
    """The base commit as far as the export's objects prove it."""

    def __init__(self, base, objects):
        self.size = len(base) // 2
        self.objects, self.trees = objects, {}
        kind, commit = objects.get(base, (None, b""))
        first = commit.split(b"\n", 1)[0]
        if kind != "commit" or not first.startswith(b"tree "):
            raise ResultError("base commit")
        self.root = first[5:].decode("ascii", "replace")

    def tree(self, oid):
        if (found := self.trees.get(oid)) is None:
            kind, data = self.objects.get(oid, (None, b""))
            if kind != "tree":
                raise ResultError("tree missing")
            found, at = {}, 0
            while at < len(data):
                space = data.index(b" ", at)
                end = data.index(b"\0", space)
                child = data[end + 1 : end + 1 + self.size]
                if len(child) != self.size or data[space + 1 : end] in found:
                    raise ResultError("tree")
                mode = data[at:space].decode("ascii", "replace")
                found[data[space + 1 : end]] = mode, child.hex()
                at = end + 1 + self.size
            self.trees[oid] = found
        return found

    def lookup(self, path, gitlinks):
        """``(mode, object)`` of the file at ``path``, or None; notes the
        submodules on the way."""
        parts = path.split("/")
        oid = self.root
        for index, part in enumerate(parts):
            entry = self.tree(oid).get(part.encode("utf-8", "surrogateescape"))
            if entry is None:
                return None
            if index == len(parts) - 1:
                if entry[0] == _TREE:
                    return None
                return canonical_mode(entry[0]), entry[1]
            if entry[0] != _TREE:
                if entry[0] == "160000":
                    gitlinks.add("/".join(parts[: index + 1]))
                return None
            oid = entry[1]


# ---- the export -------------------------------------------------------------------
# A record is a line of JSON and then, as they are, the bytes whose number ends it:
# ``["object", kind, size]``, ``["entry", path, mode, size]`` (both None for a
# deletion), ``["crlf", path]``, and ``["end"]`` last. Nothing has to hold the
# whole of one.
def write_record(stream, header, data=b""):
    stream.write(json.dumps(header, separators=(",", ":")).encode("ascii") + b"\n")
    stream.write(data)


def _header(stream):
    line = stream.readline(_HEADER)
    if not line.endswith(b"\n"):
        raise ResultError("shape")
    return json.loads(line)


def _path(value):
    """A record's path, refused over a size limit before anything is made of it:
    spelling out the folders above a path of thousands of parts takes gigabytes.
    A name that is not UTF-8 passes here and is shown as blocked."""
    if type(value) is not str or not value:
        raise ResultError("path")
    data = value.encode("utf-8", "surrogateescape")
    parts = data.split(b"/", _DEPTH_LIMIT)
    if (
        len(data) > _PATH_BYTES
        or len(parts) > _DEPTH_LIMIT
        or max(map(len, parts)) > _NAME_BYTES
    ):
        raise ResultError("path")
    return value


def _content(stream, size, room):
    if type(size) is not int or not 0 <= size <= room:
        raise ResultError("size")
    data = stream.read(size)
    if len(data) != size:
        raise ResultError("shape")
    return data


def read_export(stream, base):
    """``(write set, {path: old content})`` of an export read from ``stream``,
    verified against ``base``. Old content is there only where the export proved
    it."""
    try:
        if not OBJECT.fullmatch(base) or _header(stream) != _EXPORT:
            raise ResultError("shape")
        algorithm = "sha1" if len(base) == 40 else "sha256"
        objects, trees, shown, blobs, others = {}, 0, 0, 0, 0
        items, crlf, total = [], set(), 0
        while (head := _header(stream)) != ["end"]:
            if head[0] == "object":
                _, kind, size = head
                if kind not in ("commit", "tree", "blob"):
                    raise ResultError("object")
                blob = kind == "blob"
                blobs, others = blobs + blob, others + (not blob)
                # One old content for each entry; the commit, the root tree and
                # a tree for each changed folder.
                if blobs > MAX_ENTRIES or others > factory_result.FOLDER_LIMIT + 2:
                    raise ResultError("object")
                room = MAX_CONTENT - shown if blob else OBJECT_LIMIT - trees
                content = _content(stream, size, room)
                shown, trees = shown + blob * size, trees + (not blob) * size
                objects[_object_id(algorithm, kind.encode(), content)] = kind, content
            elif head[0] == "entry":
                _, path, mode, size = head
                if len(items) >= MAX_ENTRIES:
                    raise ResultError("entries")
                path, content = _path(path), b""
                if mode is not None:
                    if mode not in MODES:
                        raise ResultError("mode")
                    content = _content(stream, size, MAX_CONTENT - total)
                    total += size
                elif size is not None:
                    raise ResultError("content")
                items.append((path, mode, content))
            elif head[0] == "crlf" and len(crlf) < MAX_ENTRIES:
                _, path = head
                crlf.add(_path(path))
            else:
                raise ResultError("shape")
        if stream.read(1) or not items:
            raise ResultError("shape")
        # Before any folder's name is made: 20,000 paths can have 63 each.
        if too_many_folders(path for path, _, _ in items):
            raise ResultError("folders")
        proof = _Base(base, objects)
        entries, before, gitlinks = {}, {}, set()
        for path, mode, content in items:
            if path in entries:
                raise ResultError("path")
            old = proof.lookup(path, gitlinks)
            if old is not None and old[0] not in MODES:
                raise ResultError("mode")
            if old is None and mode is None:
                raise ResultError("nothing to delete")
            if old and old == (mode, _object_id(algorithm, b"blob", content)):
                raise ResultError("no change")
            if old and old[1] in objects and objects[old[1]][0] == "blob":
                before[path] = objects[old[1]][1]
            entries[path] = old, mode, content
        for path, (_, mode, _) in entries.items():
            if mode and any(entries.get(p, (0, None))[1] for p in parents(path)):
                raise ResultError("file below a file")
        crlf = frozenset(crlf) & entries.keys()
    except ResultError:
        raise
    except (ValueError, TypeError, KeyError, IndexError, RecursionError):
        raise ResultError("shape") from None
    return WriteSet(base, entries, frozenset(gitlinks), crlf), before


# ---- what the user sees ---------------------------------------------------------------
# Most severe first: the order of the listed flags.
_SEVERITY = (
    "required-check",
    "opencode",
    "git-hook",
    "ignored",
    "submodule",
    "ci",
    "tooling",
    "symlink",
    "build",
    "ignore-rules",
    "executable",
    "script",
    "not-shown",
)


_FLAG_LIMIT = 100


def _runs_by_itself(path, category):
    """Plugins, hooks and the settings that start them."""
    parts = factory_result.plain_path(path).split("/")
    if category == "git-hook":
        return True
    return category == "opencode" and (
        (
            ".opencode" in parts
            and not {"plugin", "plugins", "tool", "tools"}.isdisjoint(parts[:-1])
        )
        or (".claude" in parts and "hooks" in parts)
        or parts[-1]
        in (
            "opencode.json",
            "opencode.jsonc",
            ".mcp.json",
            "settings.json",
            "settings.local.json",
        )
    )


def _summed_up(entries, folder_of):
    """Fold bulk folders into one entry each until the list fits."""
    groups = {}
    for entry in entries:
        _, category, _, urgent = entry
        groups.setdefault((urgent, category, folder_of(entry)), []).append(entry)
    spare, result = len(entries) - _FLAG_LIMIT, []
    # Not what the user protects, then not what runs by itself, then the largest.
    for key, members in sorted(
        groups.items(),
        key=lambda item: (
            item[0][1] == "required-check",
            item[0][0],
            -len(item[1]),
            item[0],
        ),
    ):
        urgent, category, folder = key
        if spare > 0 and len(members) > 1 and folder:
            spare -= len(members) - 1
            count = sum(member[2] for member in members)
            result.append((folder, category, count, urgent))
        else:
            result.extend(members)
    return result


def _top_folder(entry):
    path, _, count, _ = entry
    return path.split("/")[0] if "/" in path or count > 1 else ""


def listed_flags(flags):
    """At most a hundred ``(path, category)``, most pressing first.

    Nothing is dropped while folders can still be summed up, and what runs by
    itself keeps its own line as long as anything else can give way.
    """

    def order(entry):
        path, category, _, urgent = entry
        rank = _SEVERITY.index(category) if category in _SEVERITY else len(_SEVERITY)
        return category != "required-check", not urgent, rank, path

    entries = [(p, c, 1, _runs_by_itself(p, c)) for p, c in flags]
    entries = _summed_up(entries, lambda entry: os.path.dirname(entry[0]))
    entries = _summed_up(entries, _top_folder)
    entries.sort(key=order)
    rows = [
        (path if count == 1 else f"{path}/ ({count} files)", category)
        for path, category, count, _ in entries[:_FLAG_LIMIT]
    ]
    # What the diff leaves out ranks last, and a cut must not take the warning
    # about it along: the files that would be cut are counted on the last line.
    if any(category == "not-shown" for _, category, _, _ in entries[_FLAG_LIMIT:]):
        cut = sum(
            count
            for _, category, count, _ in entries[_FLAG_LIMIT - 1 :]
            if category == "not-shown"
        )
        rows[-1] = (f"({cut} more file{'s' * (cut > 1)})", "not-shown")
    return rows


def section(path, old, new, hunks, note=""):
    """``(diff text, lines added, lines removed, content left out)``. A side is
    ``(mode, content)`` or None; unknown old content is None and needs ``hunks``
    to be None too."""
    label = visible(path, raw=True)
    header = f"diff --git a/{label} b/{label}\n"
    if old is None:
        header += f"new file mode {new[0]}\n"
    elif new is None:
        header += f"deleted file mode {old[0]}\n"
    elif old[0] != new[0]:
        header += f"old mode {old[0]}\nnew mode {new[0]}\n"
    header += note
    before, after = old[1] if old else b"", new[1] if new else b""
    if before == after:
        return header, 0, 0, False
    if hunks is not None:
        with contextlib.suppress(UnicodeError):
            lines = [
                visible(line, raw=True) for line in hunks.decode("utf-8").split("\n")
            ]
            added = sum(line.startswith("+") for line in lines)
            removed = sum(line.startswith("-") for line in lines)
            first = "/dev/null" if old is None else f"a/{label}"
            second = "/dev/null" if new is None else f"b/{label}"
            body = f"--- {first}\n+++ {second}\n" + "\n".join(lines)
            return header + body, added, removed, False
    size = "?" if before is None else len(before)
    summary = (
        f"Content not shown (binary or large): {size} -> {len(after)} bytes, "
        f"new sha256 {hashlib.sha256(after).hexdigest()}\n"
    )
    return header + summary, None, None, True


def _readable(data):
    """Whether a diff can show this content."""
    if data is None or len(data) > FILE_SHOWN or b"\0" in data:
        return False
    try:
        data.decode("utf-8")
    except UnicodeError:
        return False
    return True


def _lines(data):
    parts = data.split(b"\n")
    last = parts.pop()
    lines = [part + b"\n" for part in parts]
    return [*lines, last] if last else lines


def _span(start, stop):
    count = stop - start
    if count == 1:
        return b"%d" % (start + 1)
    return b"%d,%d" % (start + 1 if count else start, count)


def hunks(before, after, cells=_DIFF_CELLS):
    """``(hunks, cells matched)``: the unified hunks that turn ``before`` into
    ``after``, or None where the content is binary or too large to show."""
    if any(len(side) > FILE_SHOWN or b"\0" in side for side in (before, after)):
        return None, 0
    old, new = _lines(before), _lines(after)
    head, tail, shortest = 0, 0, min(len(old), len(new))
    while head < shortest and old[head] == new[head]:
        head += 1
    while tail < shortest - head and old[-1 - tail] == new[-1 - tail]:
        tail += 1
    # Three lines of context on each side of the changed stretch.
    skip, keep = max(head - 3, 0), max(tail - 3, 0)
    a, b = old[skip : len(old) - keep], new[skip : len(new) - keep]
    cost = (len(old) - head - tail) * (len(new) - head - tail)
    if cost <= cells:
        groups = difflib.SequenceMatcher(None, a, b).get_grouped_opcodes(3)
    else:
        cost, start, end = 0, head - skip, tail - keep
        groups = [
            [
                ("equal", 0, start, 0, start),
                ("replace", start, len(a) - end, start, len(b) - end),
                ("equal", len(a) - end, len(a), len(b) - end, len(b)),
            ]
        ]
    out = []

    def add(mark, lines):
        for line in lines:
            if line.endswith(b"\n"):
                out.append(mark + line)
            else:
                out.append(mark + line + b"\n\\ No newline at end of file\n")

    for group in groups:
        first, last = group[0], group[-1]
        old_span = _span(first[1] + skip, last[2] + skip)
        new_span = _span(first[3] + skip, last[4] + skip)
        out.append(b"@@ -%s +%s @@\n" % (old_span, new_span))
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                add(b" ", a[i1:i2])
            else:
                add(b"-", a[i1:i2])
                add(b"+", b[j1:j2])
    return b"".join(out), cost


def describe(writeset, before, *, reported=(), bare=(), protect=()):
    """What is shown of a verified write set, derived here from its content.

    ``reported`` are the workspace's flags: only those that need the checkout's
    Git settings are added, so it can warn but never silence. ``bare`` are paths
    the checkout itself shows to be inside a hidden repository. A change to a
    path matching ``protect``, the globs of the user's required checks, is
    flagged ``required-check``.
    """
    files, flags, blocked, sections, size = [], set(), [], [], 0
    left = _TOTAL_CELLS
    ignored = {item["path"] for item in reported if item.get("category") == "ignored"}
    for path, (old, mode, data) in sorted(writeset.entries.items()):
        shown = visible(path, raw=True)[:200]
        content = before.get(path)
        old_side = old and (old[0], content)
        new_side = mode and (mode, data)
        if content is None and old and mode:
            algorithm = "sha1" if len(writeset.base) == 40 else "sha256"
            if _object_id(algorithm, b"blob", data) == old[1]:
                content, old_side = data, (old[0], data)  # only the mode changes
        known = old is None or content is not None
        note = ""
        if shown in ignored:
            note = "(ignored here: git status will not show this file)\n"
        change, spent = None, 0
        # The workspace may leave the old content out of its export, or it cannot
        # be shown: what would be written is shown whole then.
        alone = (
            bool(old and mode)
            and content != data
            and not _readable(content)
            and _readable(data)
        )
        if alone:
            why = "binary or large" if known else "not sent"
            note += f"(old content {why}: the whole new content follows)\n"
            change, spent = hunks(b"", data, min(left, _DIFF_CELLS))
        elif known:
            change, spent = hunks(content or b"", data, min(left, _DIFF_CELLS))
        left -= spent
        text, added, removed, hidden = section(path, old_side, new_side, change, note)
        size += len(text.encode("utf-8", "replace"))
        if size > DIFF_LIMIT:
            raise ResultError("diff too large")
        sections.append(text)
        status = "A" if old is None else "D" if mode is None else "M"
        if status == "M" and (old[0] == "120000") != (mode == "120000"):
            status = "T"
        files.append(
            {"path": shown, "status": status, "added": added, "removed": removed}
        )
        found = set(factory_result.categories(mode or old[0], path))
        if factory_result.glob_matches(path, protect):
            found.add("required-check")
        if factory_result.plain_path(path).split("/")[-1] == ".gitignore":
            found.add("ignore-rules")  # can hide new files from status
        if hidden or alone or not known:
            found.add("not-shown")
        flags.update((shown, category) for category in found)
        reason = blocked_reason(path, old and old[0], mode, data)
        if reason or path in bare:
            blocked.append([shown, reason or "bare"])
    # What only the checkout's settings show comes from the workspace: taken for
    # changed paths alone, and listed after what was derived here.
    changed = {visible(path, raw=True)[:200] for path in writeset.entries}
    told = {
        (item["path"], item["category"])
        for item in reported
        if item.get("category") in ("ignored", "git-hook") and item["path"] in changed
    } - flags
    listed = [*listed_flags(flags), *sorted(told)][:_FLAG_LIMIT]
    return {
        "files": files[:200],
        "files_total": len(files),
        "flags": [
            {"path": path, "category": category}
            for path, category in listed
        ],
        "flags_total": len(flags) + len(told),
        "blocked": blocked[:20],
        "diff": "".join(sections),
    }
