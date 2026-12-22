"""Factory steps inside the workspace container.

Apply is the one step that writes the user's checkout, outside any sandbox. Git
only reads there: this module writes the files itself, so no attribute, filter or
hook is involved, and nothing is staged or committed. Every file to be replaced
must hold exactly its committed content. Originals are renamed aside and new files
linked in, with a journal in the Git folder: a failure puts the originals back,
and ``recover`` does the same after the process was killed.
"""

import base64
import contextlib
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import unicodedata


MAX_ENTRIES = 5000
MAX_CONTENT = 32 * 1024 * 1024  # new file content in one result
MODES = ("100644", "100755", "120000", "160000")
_JOURNAL_LIMIT = 8 * 1024 * 1024
_OBJECT = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
_STAGE = "oc-box-apply"  # both inside the Git folder
_LOCK = "oc-box-apply.lock"
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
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
    "symlink": "A path or link target goes through a symbolic link or leaves the project.",
    "filesystem": "The affected files cannot be replaced safely on this filesystem.",
    "busy": "Another apply is running on this checkout.",
    "interrupted": "An earlier apply did not finish. Recover it first.",
    "failed": "The changes could not be written. The checkout was left as it was.",
    "incomplete": "Some files could not be put back. The originals are kept in .git/oc-box-apply.",
}


class ApplyError(Exception):
    def __init__(self, code, paths=()):
        self.code, self.paths = code, list(paths)
        super().__init__(REASONS[code])


# ---- the approved result ------------------------------------------------------
def unsafe_path(path):
    """A path that must never be written, or that could mislead a reader."""
    if not path or len(path) > 4096:
        return True
    return any(
        part in ("", ".", "..")
        # Also the spellings other filesystems read as ".git".
        or part.casefold().partition(":")[0].rstrip(". ") in (".git", "git~1")
        or any(unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") for c in part)
        for part in path.split("/")
    )


def _link_target(path, data):
    """Path parts an in-tree relative link leads to, or None."""
    try:
        target = data.decode("utf-8")
    except UnicodeError:
        return None
    if not target or target.startswith("/") or len(target) > 4096:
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
                mode, encoded = new
                if mode not in MODES:
                    raise ValueError
                data = base64.b64decode(encoded, validate=True)
                total += len(data)
            if type(path) is not str or path in entries or old is None and not mode:
                raise ValueError
            entries[path] = (old, mode, data)
        if total > MAX_CONTENT:
            raise ValueError
        for path, (_, mode, _) in entries.items():
            if mode and any(entries.get(p, (0, None))[1] for p in _parents(path)):
                raise ValueError
    except (ValueError, TypeError, KeyError, IndexError):
        raise ApplyError("request") from None
    return base, entries


def digest(payload):
    """The identity a user approves: base, paths, modes and exact new content."""
    base, entries = _parse(payload)
    rows = [
        [path, old, [mode, hashlib.sha256(data).hexdigest()] if mode else None]
        for path, (old, mode, data) in sorted(entries.items())
    ]
    text = json.dumps(["oc-box-factory-apply-v1", base, rows], separators=(",", ":"))
    return hashlib.sha256(text.encode("ascii")).hexdigest()


# ---- the checkout ---------------------------------------------------------------
def _git(project, *args, allowed=(0,)):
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
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.attributesFile=/dev/null",
                *args,
            ],
            env=_GIT_ENV,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ApplyError("repository") from None
    if done.returncode not in allowed:
        raise ApplyError("repository")
    return done.stdout.decode("utf-8", "surrogateescape")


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


def _fingerprint(dir_fd, name, info, algorithm=None):
    """``(mode, digest)`` of a file or link; the Git blob ID given an algorithm."""
    hasher = hashlib.new(algorithm or "sha256")
    if stat.S_ISLNK(info.st_mode):
        data = os.fsencode(os.readlink(name, dir_fd=dir_fd))
        if algorithm:
            hasher.update(b"blob %d\0" % len(data))
        hasher.update(data)
        return "120000", hasher.hexdigest()
    if not stat.S_ISREG(info.st_mode):
        return None
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, dir_fd=dir_fd), "rb") as handle:
        current = os.fstat(handle.fileno())
        if not stat.S_ISREG(current.st_mode):
            return None
        if algorithm:
            hasher.update(b"blob %d\0" % current.st_size)
        while chunk := handle.read(1 << 20):
            hasher.update(chunk)
    return "100755" if current.st_mode & 0o100 else "100644", hasher.hexdigest()


def _matches(dir_fd, name, mode, expected, algorithm, filemode):
    info = _lstat(dir_fd, name)
    found = None if info is None else _fingerprint(dir_fd, name, info, algorithm)
    return (
        found is not None
        and found[1] == expected
        and (found[0] == mode or not filemode and "120000" not in (mode, found[0]))
    )


def _walk(root_fd, path, gone):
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
            if _lstat(descriptor, ".git") is not None:
                raise ApplyError("submodule", [path])
        return _lstat(descriptor, name)
    finally:
        os.close(descriptor)


def _plan(project, root_fd, device, base, entries, filemode):
    """Check every precondition. Returns what to do; writes nothing."""
    tree = _records(_git(project, "ls-tree", "-r", "-z", "--full-tree", base))
    index = _records(_git(project, "ls-files", "--stage", "-z"))
    gone = {path for path, (_, mode, _) in entries.items() if mode is None}
    algorithm = "sha1" if len(base) == 40 else "sha256"
    problems, existing = [], {}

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
            info = _walk(root_fd, path, gone)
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
            if not _matches(folder, name, old[0], old[1], algorithm, filemode):
                problems.append(("dirty", path))
            elif info.st_uid != os.geteuid() or os.fstat(folder).st_dev != device:
                problems.append(("filesystem", path))
        existing[path] = info

    refuse_problems()

    # Folders emptied by the deletions go away, as Git does on checkout.
    kept = {p for path, (_, mode, _) in entries.items() if mode for p in _parents(path)}
    emptied = {p for path in gone for p in _parents(path)} - kept
    remove = {}
    for folder in sorted(emptied, key=lambda p: -p.count("/")):
        with _parent(root_fd, folder) as (above, name):
            info = _lstat(above, name)
            if info is None or not stat.S_ISDIR(info.st_mode):
                continue
            with _open(name, above) as descriptor:
                inside = [f"{folder}/{child}" for child in os.listdir(descriptor)]
        if all(child in gone or child in remove for child in inside):
            remove[folder] = stat.S_IMODE(info.st_mode)

    make = set()
    for path, (_, mode, data) in sorted(entries.items()):
        if not mode:
            continue
        for folder in _parents(path):
            if folder in make:
                continue
            info = _walk(root_fd, folder, gone)
            if info is None or folder in gone:
                make.add(folder)
            elif info.st_dev != device:
                problems.append(("filesystem", path))
        info = _walk(root_fd, path, gone)
        if info is not None and stat.S_ISDIR(info.st_mode) and path not in remove:
            problems.append(("untracked", path))
        if mode == "120000" and not _link_stays(root_fd, path, data, entries, gone):
            problems.append(("symlink", path))
    refuse_problems()
    return existing, sorted(make, key=lambda p: (p.count("/"), p)), remove


def _link_stays(root_fd, path, data, entries, gone):
    """A new link must not pass through another link, which could leave the tree."""
    parts, above = _link_target(path, data)
    for end in range(above + 1, len(parts) + 1):
        step = "/".join(parts[:end])
        if step in entries and entries[step][1] == "120000":
            return False
        if step in gone:
            continue
        try:
            info = _walk(root_fd, step, gone)
        except ApplyError:
            return False
        if info is not None and stat.S_ISLNK(info.st_mode):
            return False
    return True


# ---- staging, journal and rollback ----------------------------------------------
@contextlib.contextmanager
def _locked(project):
    """``(root_fd, git_fd)`` of the checkout, with no other apply running."""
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
    try:
        with _open(project) as root_fd, _open(git_dir) as git_fd:
            flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
            lock = os.open(_LOCK, flags, 0o600, dir_fd=git_fd)
            try:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise ApplyError("busy") from None
                yield root_fd, git_fd
            finally:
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
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            with os.fdopen(os.open("journal", flags, dir_fd=stage_fd), "rb") as handle:
                data = handle.read(_JOURNAL_LIMIT + 1)
    except FileNotFoundError:
        return None
    try:
        journal = json.loads(data)
        paths = [op["path"] for op in journal["ops"]]
        paths += [*journal["make"], *(folder for folder, _ in journal["remove"])]
        if journal["state"] not in ("applying", "committed") or any(
            unsafe_path(path) for path in paths
        ):
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise ApplyError("incomplete") from None
    return journal


def _discard(git_fd):
    """Remove the staging folder, journal last. Callers know it is not needed."""
    with contextlib.suppress(OSError), _open(_STAGE, git_fd) as stage_fd:
        for part in ("new", "old"):
            with contextlib.suppress(FileNotFoundError):
                with _open(part, stage_fd) as folder:
                    for name in os.listdir(folder):
                        os.unlink(name, dir_fd=folder)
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


def _rollback(root_fd, git_fd, journal):
    """Put the originals back. Never replaces anything that is not ours.

    Works from what is on disk, so it is safe after any interruption and safe to
    repeat. Returns the paths that could not be restored.
    """
    problems = []
    ops = list(enumerate(journal["ops"]))
    with _open(_STAGE, git_fd) as stage_fd:
        for part in ("new", "old"):  # may be gone after an interrupted tidy-up
            with contextlib.suppress(FileExistsError):
                os.mkdir(part, 0o700, dir_fd=stage_fd)
        with _open("new", stage_fd) as new_fd, _open("old", stage_fd) as old_fd:
            for number, op in ops:
                staged = _lstat(new_fd, str(number))
                if not op["new"] or staged is None:
                    continue
                try:
                    with _parent(root_fd, op["path"]) as (folder, name):
                        info = _lstat(folder, name)
                        if info is None or not os.path.samestat(info, staged):
                            continue
                        if _matches(
                            folder, name, *op["new"], None, journal["filemode"]
                        ):
                            os.unlink(name, dir_fd=folder)
                        else:
                            problems.append(op["path"])  # edited since: keep it
                except (FileNotFoundError, NotADirectoryError):
                    pass
                except OSError:
                    problems.append(op["path"])
            for path in reversed(journal["make"]):
                with contextlib.suppress(OSError), _parent(root_fd, path) as (up, name):
                    os.rmdir(name, dir_fd=up)
            for path, permissions in sorted(
                journal["remove"], key=lambda item: item[0].count("/")
            ):
                try:
                    with _parent(root_fd, path) as (above, name):
                        with contextlib.suppress(FileExistsError):
                            os.mkdir(name, dir_fd=above)
                            os.chmod(name, permissions, dir_fd=above)
                except OSError:
                    problems.append(path)
            for number, op in ops:
                backup = _lstat(old_fd, str(number))
                if backup is None:
                    continue
                try:
                    with _parent(root_fd, op["path"]) as (folder, name):
                        current = _lstat(folder, name)
                        if current is None:
                            _restore(old_fd, str(number), folder, name)
                        elif os.path.samestat(current, backup):
                            os.unlink(str(number), dir_fd=old_fd)
                        else:
                            problems.append(op["path"])
                except OSError:
                    problems.append(op["path"])
    return problems


def _undo(root_fd, git_fd, journal):
    """Roll back if the checkout may have been touched, then remove the staging."""
    try:
        if _read_journal(git_fd) is not None:
            if problems := _rollback(root_fd, git_fd, journal):
                raise ApplyError("incomplete", sorted(set(problems)))
    except OSError:
        raise ApplyError("incomplete") from None
    _discard(git_fd)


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


def _stage(git_fd, entries, existing, ops):
    os.mkdir(_STAGE, 0o700, dir_fd=git_fd)
    with _open(_STAGE, git_fd) as stage_fd:
        os.mkdir("new", 0o700, dir_fd=stage_fd)
        os.mkdir("old", 0o700, dir_fd=stage_fd)
        with _open("new", stage_fd) as new_fd:
            for number, op in enumerate(ops):
                _, mode, data = entries[op["path"]]
                if not mode:
                    continue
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
                    before = existing.get(op["path"])
                    if before is not None and stat.S_ISREG(before.st_mode):
                        # Keep the user's permissions; change only execution.
                        permissions = stat.S_IMODE(before.st_mode) & 0o777
                        if executable:
                            permissions |= (permissions & 0o444) >> 2
                        else:
                            permissions &= ~0o111
                        os.fchmod(handle.fileno(), permissions)
                    handle.flush()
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
    with _open(_STAGE, git_fd) as stage_fd, _open("new", stage_fd) as new_fd:
        with _open("old", stage_fd) as old_fd:

            def originals_unchanged():
                changed = [
                    op["path"]
                    for number, op in ops
                    if op["old"]
                    and not _matches(
                        old_fd, str(number), *op["old"], algorithm, filemode
                    )
                ]
                if changed:
                    raise ApplyError("dirty", changed)

            for number, op in ops:
                if op["old"]:
                    with _parent(root_fd, op["path"]) as (folder, name):
                        os.rename(
                            name, str(number), src_dir_fd=folder, dst_dir_fd=old_fd
                        )
            originals_unchanged()  # an edit may have landed since the check
            for path, _ in sorted(journal["remove"], key=lambda i: -i[0].count("/")):
                with _parent(root_fd, path) as (above, name):
                    os.rmdir(name, dir_fd=above)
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
            originals_unchanged()


def apply(project, payload, approved):
    """Write the approved changes into the checkout's working tree.

    ``approved`` is the digest the user accepted. Raises ApplyError with the
    checkout as it was, except for the ``incomplete`` code.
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

    with _locked(project) as (root_fd, git_fd):
        journal = _read_journal(git_fd)
        if journal is not None and journal["state"] != "committed":
            raise ApplyError("interrupted")
        _discard(git_fd)
        if _head(project) != base:
            raise ApplyError("moved")
        if any(_lstat(git_fd, name) is not None for name in _OPERATIONS):
            raise ApplyError("operation")
        filemode = (
            _git(
                project,
                "config",
                "--type=bool",
                "--get",
                "core.filemode",
                allowed=(0, 1),
            ).strip()
            != "false"
        )
        device = os.fstat(root_fd).st_dev
        if os.fstat(git_fd).st_dev != device:
            raise ApplyError("filesystem")
        existing, make, remove = _plan(
            project, root_fd, device, base, entries, filemode
        )
        journal = {
            "state": "applying",
            "filemode": filemode,
            "ops": [
                {
                    "path": path,
                    "old": old,
                    "new": [mode, hashlib.sha256(data).hexdigest()] if mode else None,
                }
                for path, (old, mode, data) in sorted(entries.items())
            ],
            "make": make,
            "remove": sorted(remove.items()),
        }
        try:
            _stage(git_fd, entries, existing, journal["ops"])
            with _open(_STAGE, git_fd) as stage_fd:
                _write_journal(stage_fd, journal)
            _write(project, root_fd, git_fd, base, journal)
            with _open(_STAGE, git_fd) as stage_fd:
                _write_journal(stage_fd, {**journal, "state": "committed"})
        except BaseException as error:
            with _uninterrupted():
                _undo(root_fd, git_fd, journal)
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
    """Finish an apply whose process died: restore the originals, or tidy up.

    Only on explicit request, never as part of another call.
    """
    with _locked(project) as (root_fd, git_fd):
        journal = _read_journal(git_fd)
        state = "clean"
        if journal is not None and journal["state"] == "committed":
            state = "applied"
            _discard(git_fd)
        elif journal is not None:
            with _uninterrupted():
                _undo(root_fd, git_fd, journal)
            state = "restored"
        else:
            _discard(git_fd)
    return {"state": state}
