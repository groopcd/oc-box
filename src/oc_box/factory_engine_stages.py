"""Factory combine, verify and apply steps inside the workspace container.

Git touches agent data only inside agent sandboxes. The handlers at the end are
what the engine calls for ``factory_orch_stages``; model-written code runs only
through ``Agent.prepare`` and ``Agent.run_step``.

Apply is the one step that writes the user's checkout, outside any sandbox. Git
only reads there: this module writes the files itself, so no attribute, filter or
hook is involved, and nothing is staged or committed. Every file to be replaced
must hold exactly its committed content. Originals are renamed aside and new files
linked in, with a journal in the Git folder: a failure puts the originals back,
and ``recover`` does the same after the process was killed.

Recovery, for the coordinator. It changes the checkout, so only on the user's
request: ``factory_orch_stages.run_recover(ctx)``, which calls ``stage-recover``
with ``{}``. It needs no run data, so any engine of the workspace will do. Offer
it when apply reports an unfinished apply (``code`` ``interrupted``), ends
uncertain, or a run was left ``applying``. Reply: ``{"state": "clean" |
"restored" | "applied", "head", "kept": [path], "saved": [[path, place]]}`` or
``{"state": "incomplete", "code", "paths"}``; calling again is safe. ``head`` is
the result that was being applied: ``applied`` concerns a run only if it is that
run's head. ``kept``
paths hold content the user changed, which was left alone. ``saved`` originals
could not go back and are at ``place`` below the Git folder.
"""

import base64
import contextlib
import errno
import fcntl
import fnmatch
import hashlib
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import tempfile
import unicodedata
from dataclasses import dataclass

if __package__:
    from . import factory_agent, factory_result, factory_sandbox, factory_screenshot
    from . import file_preview_png
    from .factory_text import visible
else:
    import factory_agent
    import factory_result
    import factory_sandbox
    import factory_screenshot
    import file_preview_png
    from factory_text import visible


# Of one result. The content limit counts the changed files before the changes,
# and apart from that after them.
MAX_ENTRIES = 20000
MAX_CONTENT = 128 * 1024 * 1024
MODES = ("100644", "100755", "120000", "160000")
_JOURNAL_LIMIT = 64 * 1024 * 1024  # holds MAX_ENTRIES with long paths
_DEPTH_LIMIT = 64  # folders in one path
_PATH_BYTES = 2048
_CHUNK = 1 << 20
_NAME_BYTES = 255
_OBJECT = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
# Labels and signatures the kernel makes itself: right to lose with new content.
# Any other ``security.*`` attribute may be an access rule.
_KERNEL_LABELS = ("security.selinux", "security.ima", "security.evm")
_STAGE = "oc-box-apply"  # these three are inside the Git folder
_LOCK = "oc-box-apply.lock"
_SAVED = "oc-box-saved"
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
_OPERATIONS = (
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "rebase-merge",
    "rebase-apply",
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

REASONS = {
    "request": "The apply request is not valid.",
    "digest": "The changes differ from the ones that were approved.",
    "repository": "The project is not a Git checkout that can be changed here.",
    "moved": "The checkout is no longer at the commit the agents started from.",
    "operation": "A merge, rebase or similar Git operation is in progress.",
    "dirty": "Files to be changed have uncommitted changes.",
    "untracked": "Untracked or ignored files are in the way.",
    "unsafe": "A changed path is not safe to write.",
    "submodule": "Apply does not change submodules or nested repositories.",
    "bare": "A change would leave a folder that Git treats as a repository.",
    "symlink": "A path or link target goes through a symbolic link or leaves the project.",
    "filesystem": "The affected files cannot be replaced safely on this filesystem.",
    "attributes": "Access rules or attributes of the files could not be kept.",
    "limit": "The changes are too large or too deeply nested to apply safely.",
    "large": "A file to be changed is over 256 MiB in your checkout, too large to "
    "compare.",
    "busy": "Another apply is running on this checkout.",
    "interrupted": "An earlier apply did not finish. Recover it first.",
    "failed": "The changes could not be written. The checkout was left as it was.",
    "kept": "Files changed during apply were kept. Compare them with HEAD.",
    "incomplete": "Some files could not be put back. Recover the apply.",
}


class ApplyError(Exception):
    def __init__(self, code, paths=()):
        self.code, self.paths = code, list(paths)
        super().__init__(REASONS[code])


# ---- the approved result ------------------------------------------------------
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
        # Also the spellings other filesystems read as ".git".
        or part.casefold().partition(":")[0].rstrip(". ") in (".git", "git~1")
        or any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in part)
        for part in parts
    )


def _link_target(path, data):
    """Path parts an in-tree relative link leads to, or None."""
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
    if unsafe_path(path):
        return "unsafe"
    if "160000" in (old_mode, new_mode) or path.split("/")[-1] == ".gitmodules":
        return "submodule"
    if new_mode == "120000" and _link_target(path, data) is None:
        return "symlink"
    return None


def _item(item, base):
    """``(path, old, mode, data)`` of one untrusted entry on the commit ``base``.
    The new content is base64 text, or bytes where it never was JSON."""
    if set(item) != {"path", "old", "new"}:
        raise ValueError
    path, old, new = item["path"], item["old"], item["new"]
    mode, data = None, b""
    if old is not None:
        old = tuple(old)
        if old[0] not in MODES or len(old) != 2 or len(old[1]) != len(base):
            raise ValueError
        if not _OBJECT.fullmatch(old[1]):
            raise ValueError
    if new is not None:
        mode, data = new
        if mode not in MODES:
            raise ValueError
        if not isinstance(data, bytes):
            data = base64.b64decode(data, validate=True)
    if type(path) is not str or old is None and not mode:
        raise ValueError
    return path, old, mode, data


def _check_whole(entries, total):
    """What no entry shows by itself; ``entries`` is ``{path: (old, mode, _)}``."""
    if total > MAX_CONTENT:
        raise ValueError
    for path, (_, mode, _) in entries.items():
        if mode and any(entries.get(p, (0, None))[1] for p in _parents(path)):
            raise ValueError


def _parse(payload):
    """``(base, {path: (old, mode, data)})`` from an untrusted payload."""
    try:
        if set(payload) != {"version", "base", "entries"} or payload["version"] != 1:
            raise ValueError
        base, items = payload["base"], payload["entries"]
        if not _OBJECT.fullmatch(base) or type(items) is not list:
            raise ValueError
        if not 0 < len(items) <= MAX_ENTRIES:
            raise ValueError
        entries, total = {}, 0
        for item in items:
            path, old, mode, data = _item(item, base)
            if path in entries:
                raise ValueError
            total += len(data)
            entries[path] = (old, mode, data)
        _check_whole(entries, total)
    except (ValueError, TypeError, KeyError, IndexError):
        raise ApplyError("request") from None
    return base, entries


def digest(payload):
    """The identity a user approves: base, paths, modes and exact new content."""
    base, entries = _parse(payload)
    made = {
        path: (old, mode, mode and hashlib.sha256(data).hexdigest())
        for path, (old, mode, data) in entries.items()
    }
    return _digest_of(base, made)


def _digest_of(base, made):
    """``digest`` from ``{path: (old, mode, sha256 of the new content)}``."""
    rows = [
        [path, old, [mode, sha] if mode else None]
        for path, (old, mode, sha) in sorted(made.items())
    ]
    text = json.dumps(["oc-box-factory-apply-v1", base, rows], separators=(",", ":"))
    return hashlib.sha256(text.encode("ascii")).hexdigest()


# ---- the checkout ---------------------------------------------------------------
def _run_git(project, args, env, allowed, data=None):
    try:
        done = subprocess.run(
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
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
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


def _head(project):
    return _git(project, "rev-parse", "--verify", "HEAD^{commit}").strip()


def _records(text):
    """``path: (mode, object, ...)`` entries from ``ls-tree`` or ``ls-files -s``."""
    found = {}
    for record in text.split("\0"):
        if record:
            fields, _, path = record.partition("\t")
            found.setdefault(path, []).append(fields.split(" "))
    return found


def _crlf_checkouts(project, paths):
    """Paths Git itself checks out with CRLF line endings from LF content."""
    autocrlf = _config(project, "core.autocrlf").lower()
    native = _config(project, "core.eol").lower()
    found = set()
    for start in range(0, len(paths), 200):
        listed = _git(
            project,
            "--literal-pathspecs",
            "ls-files",
            "--eol",
            "-z",
            "--",
            *paths[start : start + 200],
        )
        for record in listed.split("\0"):
            if not record:
                continue
            info, _, path = record.partition("\t")
            stored, written, attributes = info.split(None, 2)
            words = attributes.removeprefix("attr/").split()
            if (stored, written) == ("i/lf", "w/crlf") and (
                "eol=crlf" in words
                or (
                    autocrlf == "true"
                    and "-text" not in words
                    and "eol=lf" not in words
                )
                or (native == "crlf" and {"text", "text=auto"} & set(words))
            ):
                found.add(path)
    return found


def _parents(path):
    parts = path.split("/")
    return ["/".join(parts[:index]) for index in range(1, len(parts))]


@contextlib.contextmanager
def _open(path, dir_fd=None):
    descriptor = os.open(path, _DIR, dir_fd=dir_fd)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


@contextlib.contextmanager
def _parent(root_fd, path):
    """The folder holding ``path``, reached without following any link."""
    *folders, name = path.split("/")
    descriptor = os.dup(root_fd)
    try:
        for folder in folders:
            child = os.open(folder, _DIR, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        yield descriptor, name
    finally:
        os.close(descriptor)


def _lstat(dir_fd, name):
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _identity(info):
    return info.st_dev, info.st_ino


def _fingerprint(dir_fd, name, info, algorithm=None, crlf=False):
    """``(mode, digest)`` of a file or link; the Git blob ID given an algorithm.

    With ``crlf`` the digest is of the content with LF line endings, and None
    unless every line ends in CRLF.
    """
    hasher = hashlib.new(algorithm or "sha256")

    def add(data):
        if algorithm:
            hasher.update(b"blob %d\0" % len(data))
        hasher.update(data)

    if stat.S_ISLNK(info.st_mode):
        add(os.fsencode(os.readlink(name, dir_fd=dir_fd)))
        return "120000", hasher.hexdigest()
    if not stat.S_ISREG(info.st_mode):
        return None
    with os.fdopen(os.open(name, _READ, dir_fd=dir_fd), "rb") as handle:
        current = os.fstat(handle.fileno())
        # Git or apply wrote what can match: at most this, with CRLF endings.
        if not stat.S_ISREG(current.st_mode) or current.st_size > 2 * MAX_CONTENT:
            return None
        if crlf:
            if not _hash_as_lf(handle, hasher, algorithm, current.st_size):
                return None
        else:
            if algorithm:
                hasher.update(b"blob %d\0" % current.st_size)
            for chunk in _pieces(handle, current.st_size):
                if chunk is None:
                    return None
                hasher.update(chunk)
    return "100755" if current.st_mode & 0o100 else "100644", hasher.hexdigest()


def _pieces(handle, size):
    """The file in pieces, ending with None if it has more than ``size`` bytes:
    one still being written to is not read to its end."""
    while chunk := handle.read(min(_CHUNK, size + 1)):
        size -= len(chunk)
        if size < 0:
            yield None
            return
        yield chunk


def _without_cr(handle, size):
    """The file's pieces with CRLF made LF, and each piece's LFs that had none."""
    carried = b""
    handle.seek(0)
    for chunk in _pieces(handle, size):
        if chunk is None:  # it grew, so no line count of it can be trusted
            yield b"", 1
            return
        chunk = carried + chunk
        carried = b"\r" if chunk.endswith(b"\r") else b""
        chunk = chunk[: len(chunk) - len(carried)]
        bare = chunk.count(b"\n") - chunk.count(b"\r\n")
        yield chunk.replace(b"\r\n", b"\n"), bare
    yield carried, 0


def _hash_as_lf(handle, hasher, algorithm, size):
    """Hash the content as with LF line endings. False unless every line ends in
    CRLF. A blob ID starts with the length, so that is counted first."""
    length = 0
    for piece, bare in _without_cr(handle, size):
        length += len(piece)
        if bare:
            return False
    if algorithm:
        hasher.update(b"blob %d\0" % length)
    for piece, bare in _without_cr(handle, size):
        length -= len(piece)
        if bare:
            return False
        hasher.update(piece)
    return not length  # it changed in between


def _matches(dir_fd, name, mode, expected, algorithm, filemode, crlf=False):
    info = _lstat(dir_fd, name)
    found = (
        None if info is None else _fingerprint(dir_fd, name, info, algorithm, crlf=crlf)
    )
    return (
        found is not None
        and found[1] == expected
        and (found[0] == mode or not filemode and "120000" not in (mode, found[0]))
    )


def _walk(root_fd, path, gone, forbidden):
    """``lstat`` of a path, or None. Its folders must be real and ordinary."""
    *folders, name = path.split("/")
    descriptor = os.dup(root_fd)
    try:
        for index, folder in enumerate(folders):
            info = _lstat(descriptor, folder)
            if info is None:
                return None
            if not stat.S_ISDIR(info.st_mode):
                # A file or link this result deletes may become a folder.
                if "/".join(folders[: index + 1]) in gone:
                    return None
                code = "symlink" if stat.S_ISLNK(info.st_mode) else "untracked"
                raise ApplyError(code, [path])
            child = os.open(folder, _DIR, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            # The Git folder under any name, or another repository.
            if _identity(os.fstat(descriptor)) in forbidden:
                raise ApplyError("unsafe", [path])
            if _lstat(descriptor, ".git") is not None:
                raise ApplyError("submodule", [path])
        info = _lstat(descriptor, name)
        if info is not None and _identity(info) in forbidden:
            raise ApplyError("unsafe", [path])
        return info
    finally:
        os.close(descriptor)


def _repository_layout(names):
    """Git runs commands configured in such a folder as soon as it is used there."""
    return "head" in names and ("commondir" in names or {"objects", "refs"} <= names)


def _inside_repository_layouts(root_fd, entries, gone):
    """New or changed paths below a folder that would look like a repository."""
    added = {}
    new = [path for path, (_, mode, _) in entries.items() if mode]
    for path in new:
        parts = path.split("/")
        for index in range(1, len(parts)):
            folder = "/".join(parts[:index])
            added.setdefault(folder, set()).add(parts[index].casefold())
    found = set()
    for folder, names in added.items():
        with contextlib.suppress(OSError):
            with _parent(root_fd, folder + "/_") as (descriptor, _):
                names |= {
                    name.casefold()
                    for name in os.listdir(descriptor)
                    if f"{folder}/{name}" not in gone
                }
        if _repository_layout(names):
            found.add(folder)
    return sorted(path for path in new if found.intersection(_parents(path)))


def _attribute_names(descriptor):
    try:
        return os.listxattr(descriptor)
    except OSError as error:
        if error.errno in (errno.ENOTSUP, errno.ENOSYS):
            return []
        raise


def _attributes(descriptor):
    """The attributes apply carries over. Not ``security.*``: a container may not
    set them, not even the label SELinux gave a file written on the host.
    """
    return {
        name: os.getxattr(descriptor, name)
        for name in _attribute_names(descriptor)
        if not name.startswith("security.")
    }


def _overflow_group():
    """The ID shown for every group this user namespace cannot name."""
    try:
        with open("/proc/sys/kernel/overflowgid") as handle:
            return int(handle.read())
    except (OSError, ValueError):
        return 65534


def _set_group(descriptor, group):
    """True once the file verifiably has ``group``."""
    if group == _overflow_group():
        return False  # any of several groups shows as this one
    if os.fstat(descriptor).st_gid != group:
        try:
            os.fchown(descriptor, -1, group)
        except OSError:
            return False
    return True


def _keep_attributes(source, target):
    """Give a replacement the original's group, ACL and attributes, or refuse."""
    try:
        before = os.fstat(source)
        mode = stat.S_IMODE(before.st_mode)
        if any(  # Samba or Smack rules, or capabilities: neither lost nor granted
            name.startswith("security.") and name not in _KERNEL_LABELS
            for name in _attribute_names(source)
        ):
            raise ApplyError("attributes")
        wanted, present = _attributes(source), _attributes(target)
        # Shared groups often cannot be named here. Losing one changes nobody's
        # access only if the group had exactly what everyone else has.
        if not _set_group(target, before.st_gid) and (
            (mode >> 3) & 7 != mode & 7 or "system.posix_acl_access" in wanted
        ):
            raise ApplyError("attributes")
        for name in present.keys() - wanted.keys():
            os.removexattr(target, name)
        for name, value in wanted.items():
            if present.get(name) != value:
                os.setxattr(target, name, value)
    except OSError:
        raise ApplyError("attributes") from None


@dataclass
class _Plan:
    """What the preconditions established; nothing has been written yet."""

    existing: dict  # path: lstat of the file to replace
    writes: dict  # path: exact bytes to write
    crlf: set  # paths checked out with CRLF
    groups: dict  # path: group a new file must get
    make: list
    remove: list


def _plan(project, root_fd, git_fd, forbidden, base, entries, filemode):
    """Check every precondition. Writes nothing."""
    tree = _records(_git(project, "ls-tree", "-r", "-z", "--full-tree", base))
    index = _records(_git(project, "ls-files", "--stage", "-z"))
    gone = {path for path, (_, mode, _) in entries.items() if mode is None}
    algorithm = "sha1" if len(base) == 40 else "sha256"
    device = os.fstat(root_fd).st_dev
    problems, existing, differing = [], {}, []

    def refuse_problems():
        if problems:
            code = problems[0][0]
            raise ApplyError(code, [path for found, path in problems if found == code])

    staged_folders = {p for path in index if path not in gone for p in _parents(path)}
    for path, (old, _, _) in sorted(entries.items()):
        committed = tree.get(path)
        committed = committed and (committed[0][0], committed[0][2])
        if committed != old:
            raise ApplyError("request", [path])
        if any(tree.get(p, [[""]])[0][0] == "160000" for p in _parents(path)):
            problems.append(("submodule", path))
            continue
        expected = [[*old, "0"]] if old else None
        if index.get(path) != expected or (
            old is None
            and (
                path in staged_folders
                or any(p in index and p not in gone for p in _parents(path))
            )
        ):
            problems.append(("dirty", path))
            continue
        try:
            info = _walk(root_fd, path, gone, forbidden)
        except ApplyError as error:
            problems.append((error.code, path))
            continue
        except OSError:
            problems.append(("filesystem", path))
            continue
        if old is None:
            if info is not None and not stat.S_ISDIR(info.st_mode):
                problems.append(("untracked", path))
            continue
        if info is None:
            problems.append(("dirty", path))
            continue
        with _parent(root_fd, path) as (folder, name):
            if info.st_uid != os.geteuid() or os.fstat(folder).st_dev != device:
                problems.append(("filesystem", path))
            elif stat.S_ISREG(info.st_mode) and info.st_size > 2 * MAX_CONTENT:
                problems.append(("large", path))
            elif not _matches(folder, name, *old, algorithm, filemode):
                differing.append(path)
        existing[path] = info

    # A clean checkout may hold the committed lines with CRLF endings.
    crlf = _crlf_checkouts(project, differing) if differing else set()
    for path in differing:
        old = entries[path][0]
        with _parent(root_fd, path) as (folder, name):
            if path not in crlf or not _matches(
                folder, name, *old, algorithm, filemode, crlf=True
            ):
                problems.append(("dirty", path))
    for path in _inside_repository_layouts(root_fd, entries, gone):
        problems.append(("bare", path))
    refuse_problems()

    # Folders emptied by the deletions go away, as Git does on checkout.
    kept = {p for path, (_, mode, _) in entries.items() if mode for p in _parents(path)}
    emptied = {p for path in gone for p in _parents(path)} - kept
    remove = []
    for folder in sorted(emptied, key=lambda p: -p.count("/")):
        with _parent(root_fd, folder) as (above, name):
            info = _lstat(above, name)
            if info is None or not stat.S_ISDIR(info.st_mode):
                continue
            with _open(name, above) as descriptor:
                inside = [f"{folder}/{child}" for child in os.listdir(descriptor)]
        if all(child in gone or child in remove for child in inside):
            remove.append(folder)

    make, writes, groups = set(), {}, {}
    for path, (old, mode, data) in sorted(entries.items()):
        if not mode:
            continue
        nearest = ""  # the deepest folder that already exists
        for folder in _parents(path):
            if folder not in make:
                info = _walk(root_fd, folder, gone, forbidden)
                if info is None or folder in gone:
                    make.add(folder)
                    continue
                if info.st_dev != device:
                    problems.append(("filesystem", path))
                nearest = folder
        info = _walk(root_fd, path, gone, forbidden)
        if info is not None and stat.S_ISDIR(info.st_mode) and path not in remove:
            problems.append(("untracked", path))
        if mode == "120000" and not _link_stays(
            root_fd, path, data, entries, gone, forbidden
        ):
            problems.append(("symlink", path))
        if path in crlf and b"\0" not in data and b"\r" not in data:
            data = data.replace(b"\n", b"\r\n")
        writes[path] = data
        before = existing.get(path)
        if mode != "120000" and (before is None or not stat.S_ISREG(before.st_mode)):
            # A new file is prepared in the Git folder, so it would not pick up
            # default access rules or a shared group the way Git's checkout does.
            with _parent(root_fd, f"{nearest}/_" if nearest else "_") as (above, _):
                if "system.posix_acl_default" in {
                    *_attribute_names(above),
                    *_attribute_names(git_fd),
                }:
                    problems.append(("attributes", path))
                if os.fstat(above).st_mode & stat.S_ISGID:
                    groups[path] = os.fstat(above).st_gid
    refuse_problems()
    make = sorted(make, key=lambda p: (p.count("/"), p))
    return _Plan(existing, writes, crlf & entries.keys(), groups, make, remove)


def _link_stays(root_fd, path, data, entries, gone, forbidden):
    """A new link must not pass through another link, which could leave the tree."""
    parts, above = _link_target(path, data)
    for end in range(above + 1, len(parts) + 1):
        step = "/".join(parts[:end])
        if step in entries and entries[step][1] == "120000":
            return False
        if step in gone:
            continue
        try:
            info = _walk(root_fd, step, gone, forbidden)
        except ApplyError:
            return False
        if info is not None and stat.S_ISLNK(info.st_mode):
            return False
    return True


# ---- staging, journal and rollback ----------------------------------------------
def _acquire(git_fd):
    """The held lock. Its holder removes the file, so a lock only counts while
    the file it is on is still the one at that name."""
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    for _ in range(16):
        descriptor = os.open(_LOCK, flags, 0o600, dir_fd=git_fd)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            current = _lstat(git_fd, _LOCK)
            if current is not None and os.path.samestat(current, os.fstat(descriptor)):
                return descriptor
        except BlockingIOError:
            os.close(descriptor)
            raise ApplyError("busy") from None
        except BaseException:
            os.close(descriptor)
            raise
        os.close(descriptor)
    raise ApplyError("busy")


@contextlib.contextmanager
def _locked(project):
    """``(root_fd, git_fd, forbidden)``, with no other apply on the checkout."""
    if (
        type(project) is not str
        or not os.path.isabs(project)
        or os.path.realpath(project) != project
    ):
        raise ApplyError("repository")
    top = _git(project, "rev-parse", "--show-toplevel").rstrip("\n")
    if os.path.realpath(top) != project:
        raise ApplyError("repository")
    git_dir = _git(project, "rev-parse", "--absolute-git-dir").rstrip("\n")
    common = _git(
        project, "rev-parse", "--path-format=absolute", "--git-common-dir"
    ).rstrip("\n")
    try:
        with _open(project) as root_fd, _open(git_dir) as git_fd:
            forbidden = {_identity(os.stat(path)) for path in (git_dir, common)}
            lock = _acquire(git_fd)
            try:
                yield root_fd, git_fd, forbidden
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(_LOCK, dir_fd=git_fd)  # while still holding it
                os.close(lock)
    except OSError:
        raise ApplyError("failed") from None


def _write_journal(stage_fd, journal):
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open("journal.tmp", flags, 0o600, dir_fd=stage_fd)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(journal, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.rename("journal.tmp", "journal", src_dir_fd=stage_fd, dst_dir_fd=stage_fd)
    os.fsync(stage_fd)


def _read_journal(git_fd):
    """The journal of an unfinished apply, or None if nothing was changed yet."""
    try:
        with _open(_STAGE, git_fd) as stage_fd:
            with os.fdopen(os.open("journal", _READ, dir_fd=stage_fd), "rb") as handle:
                data = handle.read(_JOURNAL_LIMIT + 1)
    except FileNotFoundError:
        return None
    try:  # rollback reads nothing that is not checked here
        journal = json.loads(data)
        paths = [*journal["make"], *journal["remove"]]
        for op in journal["ops"]:
            paths.append(op["path"])
            for side in (op["old"], op["new"]):
                if side is not None and not (
                    side[0] in MODES and _OBJECT.fullmatch(side[1])
                ):
                    raise ValueError
            if type(op["crlf"]) is not bool:
                raise ValueError
        if (
            journal["state"] not in ("applying", "committed")
            or type(journal["filemode"]) is not bool
            or not (journal["head"] is None or _OBJECT.fullmatch(journal["head"]))
            or any(unsafe_path(path) for path in paths)
        ):
            raise ValueError
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        raise ApplyError("incomplete") from None
    return journal


def _preserve(git_fd, folder_fd, name):
    """Move something that must not be deleted to a lasting place."""
    with contextlib.suppress(FileExistsError):
        os.mkdir(_SAVED, 0o700, dir_fd=git_fd)
    kept = secrets.token_hex(8)
    with _open(_SAVED, git_fd) as saved:
        os.rename(name, kept, src_dir_fd=folder_fd, dst_dir_fd=saved)
    return f"{_SAVED}/{kept}"


def _discard(git_fd):
    """Remove the staging folder, journal last. Callers know it is not needed."""
    with contextlib.suppress(OSError), _open(_STAGE, git_fd) as stage_fd:
        for part in ("new", "old", "dirs"):
            with contextlib.suppress(FileNotFoundError):
                with _open(part, stage_fd) as folder:
                    for name in os.listdir(folder):
                        remove = os.rmdir if part == "dirs" else os.unlink
                        try:
                            remove(name, dir_fd=folder)
                        except OSError:  # something was put into it since
                            _preserve(git_fd, folder, name)
                os.rmdir(part, dir_fd=stage_fd)
        # Anything else a killed process left, then the journal.
        for name in sorted(os.listdir(stage_fd), key=lambda name: name == "journal"):
            os.unlink(name, dir_fd=stage_fd)
        os.rmdir(_STAGE, dir_fd=git_fd)


@contextlib.contextmanager
def _uninterrupted():
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, _SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


@dataclass
class _Undone:
    replaced: list  # someone else's content is at the path now, and stays
    edited: list  # our new file, changed since: it stays
    saved: list  # (path, place) of changed originals that had to be set aside
    failed: list  # could not be restored; the journal is kept


def _rollback(root_fd, git_fd, journal):
    """Put the originals back. Never replaces or deletes anyone's changes.

    Works from the journal and what is on disk, so it is safe after any
    interruption and safe to repeat. An original that still has its committed
    content need not be kept when something else now holds its place.
    """
    undone = _Undone([], [], [], [])
    ops = list(enumerate(journal["ops"]))
    filemode = journal["filemode"]
    with _open(_STAGE, git_fd) as stage_fd:
        for part in ("new", "old", "dirs"):  # may be gone after a partial tidy-up
            with contextlib.suppress(FileExistsError):
                os.mkdir(part, 0o700, dir_fd=stage_fd)
        with (
            _open("new", stage_fd) as new_fd,
            _open("old", stage_fd) as old_fd,
            _open("dirs", stage_fd) as dirs_fd,
        ):
            for number, op in ops:
                staged = _lstat(new_fd, str(number))
                if not op["new"] or staged is None:
                    continue
                try:
                    with _parent(root_fd, op["path"]) as (folder, name):
                        info = _lstat(folder, name)
                        if info is None or not os.path.samestat(info, staged):
                            continue
                        if _matches(folder, name, *op["new"], None, filemode):
                            os.unlink(name, dir_fd=folder)
                        else:
                            undone.edited.append(op["path"])
                except (FileNotFoundError, NotADirectoryError):
                    pass
                except OSError as error:
                    if error.errno != errno.ENAMETOOLONG:  # then it is not there
                        undone.failed.append(op["path"])
            for path in reversed(journal["make"]):
                with contextlib.suppress(OSError), _parent(root_fd, path) as (up, name):
                    os.rmdir(name, dir_fd=up)
            for number, path in sorted(
                enumerate(journal["remove"]), key=lambda item: item[1].count("/")
            ):
                if _lstat(dirs_fd, str(number)) is None:
                    continue
                try:
                    with _parent(root_fd, path) as (above, name):
                        if _lstat(above, name) is None:
                            os.rename(
                                str(number),
                                name,
                                src_dir_fd=dirs_fd,
                                dst_dir_fd=above,
                            )
                        else:  # made again meanwhile
                            os.rmdir(str(number), dir_fd=dirs_fd)
                except OSError:
                    undone.failed.append(path)
            for number, op in ops:
                backup = _lstat(old_fd, str(number))
                if backup is None:
                    continue
                path, old = op["path"], op["old"]
                try:
                    with _parent(root_fd, path) as (folder, name):
                        current = _lstat(folder, name)
                        if current is None:
                            _restore(old_fd, str(number), folder, name)
                        elif os.path.samestat(current, backup):
                            os.unlink(str(number), dir_fd=old_fd)
                        elif _matches(
                            old_fd,
                            str(number),
                            *old,
                            "sha1" if len(old[1]) == 40 else "sha256",
                            filemode,
                            crlf=op["crlf"],
                        ):
                            os.unlink(str(number), dir_fd=old_fd)  # Git has it
                            if path not in undone.edited:
                                undone.replaced.append(path)
                        else:
                            place = _preserve(git_fd, old_fd, str(number))
                            undone.saved.append((path, place))
                except OSError:
                    undone.failed.append(path)
    return undone


def _undo(root_fd, git_fd, journal):
    """Roll back, then remove the staging unless something could not be restored."""
    try:
        undone = _rollback(root_fd, git_fd, journal)
    except OSError:
        raise ApplyError("incomplete") from None
    if undone.failed:
        paths = undone.failed + [path for path, _ in undone.saved]
        raise ApplyError("incomplete", sorted(set(paths)))
    _discard(git_fd)
    return undone


def _restore(old_fd, backup, folder, name):
    try:
        os.link(
            backup, name, src_dir_fd=old_fd, dst_dir_fd=folder, follow_symlinks=False
        )
    except FileExistsError:
        raise
    except OSError:  # no hard link allowed here; the name was just seen to be free
        os.rename(backup, name, src_dir_fd=old_fd, dst_dir_fd=folder)
    else:
        os.unlink(backup, dir_fd=old_fd)


def _stage(root_fd, git_fd, entries, plan, ops):
    os.mkdir(_STAGE, 0o700, dir_fd=git_fd)
    with _open(_STAGE, git_fd) as stage_fd:
        for part in ("new", "old", "dirs"):
            os.mkdir(part, 0o700, dir_fd=stage_fd)
        with _open("new", stage_fd) as new_fd:
            for number, op in enumerate(ops):
                path = op["path"]
                mode = entries[path][1]
                if not mode:
                    continue
                data = plan.writes[path]
                if mode == "120000":
                    os.symlink(data, str(number), dir_fd=new_fd)
                    continue
                executable = mode == "100755"
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                descriptor = os.open(
                    str(number), flags, 0o777 if executable else 0o666, dir_fd=new_fd
                )
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    before = plan.existing.get(path)
                    if before is not None and stat.S_ISREG(before.st_mode):
                        with _parent(root_fd, path) as (folder, name):
                            source = os.open(name, _READ, dir_fd=folder)
                        try:
                            _keep_attributes(source, handle.fileno())
                        except ApplyError as error:
                            raise ApplyError(error.code, [path]) from None
                        finally:
                            os.close(source)
                        # Keep the user's permissions; change only execution.
                        permissions = stat.S_IMODE(before.st_mode) & 0o777
                        if executable:
                            permissions |= (permissions & 0o444) >> 2
                        else:
                            permissions &= ~0o111
                        os.fchmod(handle.fileno(), permissions)
                    elif path in plan.groups and not _set_group(
                        handle.fileno(), plan.groups[path]
                    ):
                        # The shared group cannot be given: grant the other
                        # group no more than everyone gets.
                        current = stat.S_IMODE(os.fstat(handle.fileno()).st_mode)
                        os.fchmod(
                            handle.fileno(),
                            current & ~0o070 | current & (current & 7) << 3,
                        )
                    os.fsync(handle.fileno())
            os.fsync(new_fd)
        _require_hard_links(stage_fd)


def _require_hard_links(stage_fd):
    """Without them a new file could not be added without risking an overwrite."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    os.close(os.open("probe", flags, 0o600, dir_fd=stage_fd))
    try:
        os.link("probe", "linked", src_dir_fd=stage_fd, dst_dir_fd=stage_fd)
        os.unlink("linked", dir_fd=stage_fd)
    except OSError:
        raise ApplyError("filesystem") from None
    finally:
        os.unlink("probe", dir_fd=stage_fd)


def _write(project, root_fd, git_fd, base, journal):
    """Move originals aside, fix the folders, then link the new files in."""
    ops = list(enumerate(journal["ops"]))
    filemode = journal["filemode"]
    algorithm = "sha1" if len(base) == 40 else "sha256"
    with (
        _open(_STAGE, git_fd) as stage_fd,
        _open("new", stage_fd) as new_fd,
        _open("old", stage_fd) as old_fd,
        _open("dirs", stage_fd) as dirs_fd,
    ):

        def nothing_changed():
            changed = [
                op["path"]
                for number, op in ops
                if op["old"]
                and not _matches(
                    old_fd,
                    str(number),
                    *op["old"],
                    algorithm,
                    filemode,
                    crlf=op["crlf"],
                )
            ]
            if changed:
                raise ApplyError("dirty", changed)
            for number, path in enumerate(journal["remove"]):
                if _lstat(dirs_fd, str(number)) is not None:
                    with _open(str(number), dirs_fd) as moved:
                        if os.listdir(moved):
                            raise ApplyError("untracked", [path])

        for number, op in ops:
            if op["old"]:
                with _parent(root_fd, op["path"]) as (folder, name):
                    os.rename(name, str(number), src_dir_fd=folder, dst_dir_fd=old_fd)
        nothing_changed()  # an edit may have landed since the check
        # Moved rather than removed, so rolling back restores them exactly.
        for number, path in sorted(
            enumerate(journal["remove"]), key=lambda item: -item[1].count("/")
        ):
            with _parent(root_fd, path) as (above, name):
                os.rename(name, str(number), src_dir_fd=above, dst_dir_fd=dirs_fd)
        nothing_changed()
        for path in journal["make"]:
            with _parent(root_fd, path) as (above, name):
                os.mkdir(name, dir_fd=above)
        for number, op in ops:
            if not op["new"]:
                continue
            with _parent(root_fd, op["path"]) as (folder, name):
                try:
                    # Fails instead of overwriting a file that just appeared.
                    os.link(
                        str(number),
                        name,
                        src_dir_fd=new_fd,
                        dst_dir_fd=folder,
                        follow_symlinks=False,
                    )
                except FileExistsError:
                    raise ApplyError("untracked", [op["path"]]) from None
                os.fsync(folder)
        if _head(project) != base:
            raise ApplyError("moved")
        nothing_changed()


def apply(project, payload, approved, head=None):
    """Write the approved changes into the checkout's working tree.

    ``approved`` is the digest of the result the user was shown; ``head`` names
    that result for a later ``recover``. Raises ApplyError with the checkout as
    it was, except: ``kept`` when files changed while applying were left as they
    are, and ``incomplete`` when ``recover`` is needed.
    """
    base, entries = _parse(payload)
    if approved != digest(payload):
        raise ApplyError("digest")
    blocked = []
    for path, (old, mode, data) in sorted(entries.items()):
        if code := blocked_reason(path, old and old[0], mode, data):
            blocked.append((code, path))
    if blocked:
        code = blocked[0][0]
        raise ApplyError(code, [path for found, path in blocked if found == code])

    with _locked(project) as (root_fd, git_fd, forbidden):
        journal = _read_journal(git_fd)
        if journal is not None and journal["state"] != "committed":
            raise ApplyError("interrupted")
        _discard(git_fd)
        if _head(project) != base:
            raise ApplyError("moved")
        if any(_lstat(git_fd, name) is not None for name in _OPERATIONS):
            raise ApplyError("operation")
        filemode = _config(project, "core.filemode", "bool") != "false"
        if os.fstat(git_fd).st_dev != os.fstat(root_fd).st_dev:
            raise ApplyError("filesystem")
        plan = _plan(project, root_fd, git_fd, forbidden, base, entries, filemode)
        journal = {
            "state": "applying",
            "head": head,
            "filemode": filemode,
            "ops": [
                {
                    "path": path,
                    "old": old,
                    "crlf": path in plan.crlf,
                    "new": [mode, hashlib.sha256(plan.writes[path]).hexdigest()]
                    if mode
                    else None,
                }
                for path, (old, mode, _) in sorted(entries.items())
            ],
            "make": plan.make,
            "remove": plan.remove,
        }
        # A journal that could not be read back would block recovery.
        if len(json.dumps({**journal, "state": "committed"})) > _JOURNAL_LIMIT:
            raise ApplyError("limit")
        touching = False
        try:
            _stage(root_fd, git_fd, entries, plan, journal["ops"])
            with _open(_STAGE, git_fd) as stage_fd:
                _write_journal(stage_fd, journal)
            touching = True  # from here the checkout may differ
            _write(project, root_fd, git_fd, base, journal)
            with _open(_STAGE, git_fd) as stage_fd:
                _write_journal(stage_fd, {**journal, "state": "committed"})
        except BaseException as error:
            with _uninterrupted():
                if not touching:
                    _discard(git_fd)
                else:  # from memory, whatever happened to the file on disk
                    undone = _undo(root_fd, git_fd, journal)
                    if undone.edited or undone.saved:
                        paths = undone.edited + [path for path, _ in undone.saved]
                        raise ApplyError("kept", sorted(set(paths))) from None
            if isinstance(error, ApplyError) or not isinstance(error, Exception):
                raise
            raise ApplyError("failed") from None
        _discard(git_fd)
    return {
        "state": "applied",
        "written": sorted(p for p, (_, mode, _) in entries.items() if mode),
        "removed": sorted(p for p, (_, mode, _) in entries.items() if not mode),
    }


def recover(project):
    """Finish an apply that did not: restore the originals, or tidy up.

    Only on explicit request, never as part of another call. Returns ``state``
    (``clean``, ``restored`` or ``applied``), the ``head`` of the apply that was
    unfinished, which need not be the caller's, the ``kept`` paths whose current
    content was left alone, and ``saved`` (path, place) pairs of originals set
    aside in the Git folder. Raises ApplyError; calling again is safe.
    """
    with _locked(project) as (root_fd, git_fd, _):
        journal = _read_journal(git_fd)
        head = journal and journal["head"]
        result = {"state": "clean", "head": head, "kept": [], "saved": []}
        if journal is None or journal["state"] == "committed":
            result["state"] = "clean" if journal is None else "applied"
            _discard(git_fd)
        else:
            with _uninterrupted():
                undone = _undo(root_fd, git_fd, journal)
            result = {
                "state": "restored",
                "head": head,
                "kept": sorted(set(undone.replaced + undone.edited)),
                "saved": undone.saved,
            }
    return result


# ---- Git on agent data: only ever inside an agent sandbox --------------------------
_BUNDLE_LIMIT = 256 * 1024 * 1024  # all bundles of one step together
_REPORT_LIMIT = 64 * 1024 * 1024
_DIFF_LIMIT = 8 * 1024 * 1024
# What the commits read by one step may hold, refused before Git unpacks any:
# versions the agents replaced count too. No one object may exceed MAX_CONTENT.
_UNPACKED_LIMIT = 4 * MAX_CONTENT
_OBJECT_LIMIT = 20 * MAX_ENTRIES
_FOLDER_LIMIT = 5 * MAX_ENTRIES  # changed folders in one listing
# What the derive script writes to disk: both sides, the hunks and a line each.
_STREAM_LIMIT = 2 * MAX_CONTENT + _DIFF_LIMIT + 64 * 1024 * 1024
_FILE_SHOWN = 1024 * 1024
_PAGE = 64 * 1024  # characters; below the 1 MiB protocol line however escaped
_TAIL = 64 * 1024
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
_PRELUDE = r"""
import base64, json, os, re, subprocess, sys, zlib

clone, args = sys.argv[1], sys.argv[2:]
limits, spent = {}, {"unpacked": 0, "objects": 0}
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
           "-c", "maintenance.auto=false", "-c", "gc.auto=0"]


def run(*a, **options):
    return subprocess.run(command + list(a), env=env, stdout=subprocess.PIPE, **options)


def git(*a, **options):
    return run(*a, check=True, **options).stdout


def text(*a):
    return git(*a).decode("ascii").strip()


def name(token):
    return token.decode("utf-8", "surrogateescape")


def done(report):
    json.dump(report, sys.stdout)
    sys.exit(0)


def over(limit):
    done({"error": "artifact", "limit": limit})


def frames():
    head = json.loads(sys.stdin.buffer.readline())
    limits.update(head["limits"])
    return [sys.stdin.buffer.read(size) for size in head["sizes"]]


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
        if kind in (6, 7):  # what counts is the object it makes
            size = made_by(first)
            allow(size)
        spent["unpacked"] += size


def differences(old, new):
    # The files diff-tree finds between two trees, as (fields, path), read as they
    # come: a change too large is refused after its first entries, not listed
    # whole. Folders are counted too, as a few shared trees can stand for millions.
    listing = subprocess.Popen(
        command + ["diff-tree", "-r", "-t", "-z", "--no-renames", "--no-abbrev",
                   old, new], env=env, stdout=subprocess.PIPE)
    found, folders, fields, rest = [], 0, None, b""
    while chunk := listing.stdout.read(65536):
        *tokens, rest = (rest + chunk).split(b"\0")
        for token in tokens:
            if fields is None:
                fields = token.decode("ascii").lstrip(":").split()
                continue
            if set(fields[:2]) <= {"040000", "000000"}:
                folders += 1
            else:
                found.append((fields, name(token)))
            fields = None
            if len(found) > limits["files"] or folders > limits["folders"]:
                listing.kill()
                over("files" if len(found) > limits["files"] else "folders")
    if listing.wait():
        done({"error": "engine"})
    return found


def fetch(data, ref):
    try:
        measure(data)
    except (IndexError, zlib.error):
        done({"error": "artifact"})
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
base, conflicted = args[0], set(json.loads(args[1]))
settled_in = json.loads(args[2])
marker_data, resolved_data = frames()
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
changed = git("diff-tree", "-r", "-z", "--no-renames", "--name-only",
              tree(marker), tree(resolved)).split(b"\0")
# The resolver may only touch what collided, so it cannot drop other work.
if not {name(path) for path in changed if path} <= conflicted:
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
changed = git("diff-tree", "-r", "-z", "--no-renames", "--name-only",
              tree(previous), tree(fixed)).split(b"\0")
commit = commit_on(base, tree(fixed))
git("update-ref", "HEAD", commit)
done({"head": commit, "changed": [name(path) for path in changed if path]})
"""
)

# Writes a header line, then for each entry a line and its old content, new content
# and hunks as they are, so that nothing has to hold them all.
_DERIVE_SCRIPT = (
    _PRELUDE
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
listed = {}
for path in git("ls-tree", "-r", "-z", "--name-only", head).split(b"\0"):
    parts = name(path).split("/")
    for index in range(1, len(parts)):
        folder = "/".join(parts[:index])
        listed.setdefault(folder, set()).add(parts[index].casefold())
layouts = {folder for folder, names in listed.items()
           if "head" in names and ("commondir" in names or {"objects", "refs"} <= names)}
bare = [e[0] for e in entries if e[2] != "000000" and any(
    e[0].startswith(folder + "/") for folder in layouts)]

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

mode, base, listed = args[0], args[1], json.loads(args[2])
data, diff = frames()
head = fetch(data, "refs/factory/combined")
# The copy as the user's checkout is: undo what preparing changed in it.
git("reset", "-q", "--hard", base)
tokens = git("diff-tree", "-r", "-z", "--no-renames", "--no-abbrev",
             tree(base), tree(head)).split(b"\0")
changes = []
for index in range(0, len(tokens) - 1, 2):
    fields = tokens[index].decode("ascii").lstrip(":").split()
    changes.append((fields[4], name(tokens[index + 1]), fields[1], fields[3]))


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
    parts = path.lower().split("/")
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


def _listed(flags):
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


def _section(path, old, new, hunks, note=""):
    """``(diff text, lines added, lines removed, content left out)``."""
    label = visible(path, raw=True)
    header = f"diff --git a/{label} b/{label}\n"
    if old is None:
        header += f"new file mode {new[0]}\n"
    elif new is None:
        header += f"deleted file mode {old[0]}\n"
    elif old[0] != new[0]:
        header += f"old mode {old[0]}\nnew mode {new[0]}\n"
    header += note
    before, after = old[2] if old else b"", new[2] if new else b""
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
    summary = (
        f"Content not shown (binary or large): {len(before)} -> {len(after)} bytes, "
        f"new sha256 {hashlib.sha256(after).hexdigest()}\n"
    )
    return header + summary, None, None, True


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
            sides.append(None if mode == "000000" else (mode, oid, data or b""))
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
        for folder in _parents(path):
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
                    [base, str(_FILE_SHOWN), str(_DIFF_LIMIT)],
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


def _entry(path, old, new):
    """A change as an entry of a payload, the new content as it is."""
    return {"path": path, "old": old and list(old[:2]), "new": new and [new[0], new[2]]}


# ---- the engine's handlers ---------------------------------------------------------------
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
        "conflicts": report["conflicts"][:200],
        "settle": [_settled_in(path) for path, _ in report["conflicts"][:200]],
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
        "conflicts": conflicts[:200],
        "settle": [_settled_in(path) for path, _ in conflicts[:200]],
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
    blobs = [_load(engine, _COMBINED), _bundle(result)]
    with _copy(engine, "resolve", base) as agent:
        report = _scripted(
            engine,
            agent,
            _RESOLVE_SCRIPT,
            [
                base,
                json.dumps(state["conflicts"]),
                json.dumps(
                    {
                        path: aside
                        for path in state["conflicts"]
                        if (aside := _settled_in(path)) != path
                    }
                ),
            ],
            blobs,
        )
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
    made, total = {}, 0  # what ``digest`` takes of each, the content left behind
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
            section, added, removed, hidden = _section(path, old, new, hunks, note)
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
            if any(fnmatch.fnmatchcase(path, glob) for glob in protect):
                found.add("required-check")
            if path.split("/")[-1] == ".gitignore":
                found.add("ignore-rules")  # can hide new files from status
            if hidden:
                found.add("not-shown")
            if path in ignored:
                found.add("ignored")
            if hooks and (path == hooks or path.startswith(hooks + "/")):
                found.add("git-hook")  # the checkout runs hooks from there
            flags.update((shown, category) for category in found)
            reason = blocked_reason(
                path, old and old[0], new and new[0], new[2] if new else b""
            )
            if reason or path in layouts:
                blocked.append([shown, reason or "bare"])
            try:  # what apply later writes must be what is shown here
                name, before, mode, data = _item(_entry(path, old, new), base)
                if name in made:
                    raise ValueError
            except (ValueError, TypeError, KeyError, IndexError):
                raise StageError("artifact") from None
            total += len(data)
            made[name] = before, mode, mode and hashlib.sha256(data).hexdigest()
    try:
        _check_whole(made, total)
    except ValueError:
        raise StageError("artifact") from None
    approved = _digest_of(base, made)
    _save(engine, _SHOWN, "".join(sections).encode("utf-8"))
    state = {**state, "described": True, "digest": approved}
    _save(engine, _STATE, json.dumps(state).encode())
    return {
        "head": state["head"],
        "files": files[:200],
        "files_total": len(files),
        "flags": [
            {"path": path, "category": category} for path, category in _listed(flags)
        ],
        "flags_total": len(flags),
        "blocked": blocked[:20],
    }


def _diff_page(engine, args):
    _select(engine, args)
    text = _load(engine, _SHOWN).decode("utf-8")
    start = args["offset"]
    end = start + _PAGE
    return {"text": text[start:end], "next": end if end < len(text) else None}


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
        [mode, state["base"], json.dumps(listed)],
        [_load(engine, _COMBINED), shown],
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
        "output": "\n".join(lines),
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
    return {"state": state, "exit": status, "output": "\n".join(lines)}


def _apply_stored(engine, args):
    """Write the approved commit's changes into the user's checkout."""
    _select(engine, args)
    base = args["base"]
    with _derive(engine, base) as (state, changes, _):
        if state["head"] != args["head"]:
            raise StageError("artifact")
        entries = [_entry(path, old, new) for path, old, new, _ in changes()]
    try:
        apply(
            os.path.realpath(engine.project),
            {"version": 1, "base": base, "entries": entries},
            state.get("digest"),  # recorded when the diff was made
            head=state["head"],
        )
    except ApplyError as error:
        doubtful = error.code in ("incomplete", "kept")
        return {
            "state": "uncertain" if doubtful else "refused",
            "code": error.code,
            "paths": [visible(path, raw=True)[:200] for path in error.paths[:20]],
        }
    return {"state": "applied"}


def _recover_apply(engine, args):
    """Needs no run data: any engine for the workspace can finish an apply."""
    try:
        result = recover(os.path.realpath(engine.project))
    except ApplyError as error:
        return {
            "state": "incomplete",
            "code": error.code,
            "paths": [visible(path, raw=True)[:200] for path in error.paths[:20]],
        }
    return {
        "state": result["state"],
        "head": result["head"],
        "kept": [visible(path, raw=True)[:200] for path in result["kept"][:20]],
        "saved": [
            [visible(path, raw=True)[:200], place]
            for path, place in result["saved"][:20]
        ],
    }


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
            return {"error": "artifact" if error.code == "bundle" else "engine"}

    return handle


HANDLERS = {
    "stage-combine": _handler(_combine),
    "stage-resolved": _handler(_resolved),
    "stage-fixed": _handler(_fixed),
    "stage-move": _handler(_move),
    "stage-describe": _handler(_describe),
    "stage-diff": _handler(_diff_page),
    "stage-checks-open": _handler(_checks_open),
    "stage-check": _handler(_check),
    "stage-checks-close": _handler(_checks_close),
    "stage-shot": _handler(_shot),
    "stage-browser": _handler(_browser),
    "stage-apply": _handler(_apply_stored),
    "stage-recover": _handler(_recover_apply),
    "stage-round": _handler(_round_open),
    "stage-keep": _handler(_slot_keep),
    "stage-adopt": _handler(_slot_adopt),
}
