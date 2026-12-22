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
"""

import base64
import contextlib
import difflib
import fcntl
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

if __package__:
    from . import factory_agent, factory_result, factory_sandbox
else:
    import factory_agent
    import factory_result
    import factory_sandbox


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


# ---- Git on agent data: only ever inside an agent sandbox --------------------------
_BUNDLE_LIMIT = 256 * 1024 * 1024  # all bundles of one step together
_REPORT_LIMIT = 192 * 1024 * 1024
_DIFF_LIMIT = 8 * 1024 * 1024
_INLINE_DIFF = 128 * 1024  # larger diffs reach a reviewer as a file
_FILE_SHOWN = 1024 * 1024
_PAGE = 64 * 1024  # characters; below the 1 MiB protocol line however escaped
_TAIL = 64 * 1024
_STEP_TIMEOUT = 1800
_WORK_TIMEOUT = 900  # each preparation or check
_COMBINED, _SHOWN, _STATE = "combined.bundle", "combined.diff", "combined.json"

# Shared start of the scripts below, run with python3 -I. argv: clone, arguments.
# Bundles arrive on standard input.
_PRELUDE = r"""
import base64, json, os, re, subprocess, sys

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


def frames():
    sizes = json.loads(sys.stdin.buffer.readline())
    return [sys.stdin.buffer.read(size) for size in sizes]


def fetch(data, ref):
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
# No attributes at all: a committed "merge=union" must not hide a collision.
env["GIT_ATTR_SOURCE"] = text("hash-object", "-t", "tree", "-w", "/dev/null")
heads = []
for number, data in enumerate(frames()):
    head = fetch(data, "refs/factory/r%d" % number)
    if not descends(base, head):
        done({"error": "artifact"})
    heads.append(head)
current, found, labels = tree(base), {}, []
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


if not found and current == tree(base):
    done({"empty": True})
resolvable = all(kinds == {"contents"} and marked(path) for path, kinds in found.items())
commit = commit_on(base, current)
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
marker_data, resolved_data = frames()
marker = fetch(marker_data, "refs/factory/marker")
resolved = fetch(resolved_data, "refs/factory/resolved")
if not descends(base, resolved):
    done({"error": "artifact"})
changed = git("diff-tree", "-r", "-z", "--no-renames", "--name-only",
              tree(marker), tree(resolved)).split(b"\0")
# The resolver may only touch what collided, so it cannot drop other work.
if not {name(path) for path in changed if path} <= conflicted:
    done({"error": "conflicts"})


def markers(commit, path):
    shown = run("cat-file", "blob", commit + ":" + path, stderr=subprocess.DEVNULL)
    if shown.returncode:
        return 0
    pattern = rb"(?m)^(?:(?:<{7}|>{7}|\|{7})(?: [^\n]*)?|={7})\r?$"
    return len(re.findall(pattern, shown.stdout))


if any(markers(resolved, path) > markers(base, path) for path in conflicted):
    done({"error": "conflicts"})
if tree(resolved) == tree(base):
    done({"empty": True})
commit = commit_on(base, tree(resolved))
git("update-ref", "HEAD", commit)
done({"head": commit})
"""
)

_DERIVE_SCRIPT = (
    _PRELUDE
    + r"""
base, limit = args[0], int(args[1])
(data,) = frames()
head = fetch(data, "refs/factory/combined")
if text("rev-list", "--parents", "-n", "1", head).split() != [head, base]:
    done({"error": "artifact"})
tokens = git("diff-tree", "-r", "-z", "--no-renames", "--no-abbrev",
             tree(base), tree(head)).split(b"\0")
entries = []
for index in range(0, len(tokens) - 1, 2):
    fields = tokens[index].decode("ascii").lstrip(":").split()
    entries.append([name(tokens[index + 1])] + fields[:4])


def blob_ids(side):
    return [e[3 + side] for e in entries if e[1 + side] not in ("000000", "160000")]


for side in (0, 1):
    asked = "".join(oid + "\n" for oid in blob_ids(side)).encode()
    sizes = git("cat-file", "--batch-check=%(objectsize)", input=asked).split()
    if sum(map(int, sizes)) > limit:
        done({"error": "artifact"})
contents = {}
for oid in set(blob_ids(0) + blob_ids(1)):
    contents[oid] = base64.b64encode(git("cat-file", "blob", oid)).decode("ascii")
for entry in entries:
    entry.extend([contents.get(entry[3]), contents.get(entry[4])])
done({"head": head, "entries": entries})
"""
)

_LOAD_SCRIPT = (
    _PRELUDE
    + r"""
trusted = args[0]  # the base commit for a reviewer's copy, else empty
data, diff = frames()
head = fetch(data, "refs/factory/combined")
git("update-ref", "HEAD", head)
git("reset", "-q", "--hard")


def steers(path):
    parts = path.lower().split("/")
    return bool({".opencode", ".claude", ".agents"} & set(parts)) or parts[-1] in (
        "opencode.json", "opencode.jsonc", ".mcp.json",
        "agents.md", "claude.md", "context.md")


if trusted:
    # A reviewer's OpenCode must not take setup, plugins or instructions from
    # the change it is judging: that code could answer in the model's place.
    changed = git("diff-tree", "-r", "-z", "--no-renames", "--name-only",
                  tree(trusted), tree(head)).split(b"\0")
    paths = [path for path in (name(token) for token in changed if token)
             if steers(path)]
    for path in paths:
        target = os.path.join(clone, path)
        if os.path.islink(target) or os.path.isfile(target):
            os.unlink(target)
    for path in paths:
        if run("cat-file", "-e", trusted + ":" + path,
               stderr=subprocess.DEVNULL).returncode == 0:
            git("--literal-pathspecs", "checkout", "-q", trusted, "--", path)
if diff:
    with open(os.path.join(clone, ".git", "factory-review.diff"), "wb") as handle:
        handle.write(diff)
done({"head": head})
"""
)


class StageError(Exception):
    """A step cannot go on; ``reason`` is one of the run's failure reasons."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


@contextlib.contextmanager
def _copy(engine, purpose, base):
    """A fresh private copy at ``base``, removed afterwards."""
    agent = engine.new_agent(f"{purpose}-{secrets.token_hex(4)}")
    try:
        agent.create(base)
        yield agent
    finally:
        agent.cleanup(keep_result=False)


def _scripted(engine, agent, script, args, blobs):
    with tempfile.TemporaryFile(dir=engine.run_dir) as frames:
        frames.write(json.dumps([len(blob) for blob in blobs]).encode() + b"\n")
        for blob in blobs:
            frames.write(blob)
        frames.seek(0)
        status, output, cut = agent.run_step(
            ["/usr/bin/python3", "-I", "-B", "-c", script, agent.clone, *args],
            stdin=frames,
            timeout=_STEP_TIMEOUT,
            limit=_REPORT_LIMIT,
            system=True,  # nothing from the agent's environment
        )
    if cut:
        raise StageError("artifact")
    try:
        report = json.loads(output) if status == 0 else None
    except (ValueError, RecursionError):
        report = None
    if type(report) is not dict:
        raise StageError("engine")
    if "error" in report:
        raise StageError(report["error"])
    return report


def _save(engine, name, data):
    path = os.path.join(engine.run_dir, name)
    with tempfile.NamedTemporaryFile(dir=engine.run_dir, delete=False) as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(handle.name, path)


def _load(engine, name):
    try:
        with open(os.path.join(engine.run_dir, name), "rb") as handle:
            data = handle.read(_BUNDLE_LIMIT + 1)
    except OSError:
        raise StageError("artifact") from None
    if len(data) > _BUNDLE_LIMIT:
        raise StageError("artifact")
    return data


def _state(engine):
    try:
        return json.loads(_load(engine, _STATE))
    except ValueError:
        raise StageError("artifact") from None


def _bundle(result):
    """The bytes of an agent's result, still the one that was checked."""
    try:
        with open(result.bundle, "rb") as handle:
            data = handle.read(_BUNDLE_LIMIT + 1)
        factory_result.bundle_prerequisites(data)
        header = data[: data.find(b"\n\n") + 2]
        if (
            len(data) > _BUNDLE_LIMIT
            or f"\n{result.head} HEAD\n\n".encode() not in header
        ):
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
def _visible(text):
    """Escape control and direction characters that could disguise content."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text.replace("\t", "    ")
    )


def _lines(data):
    parts = data.decode("utf-8").split("\n")
    lines = [_visible(part) + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(_visible(parts[-1]) + "\n\\ No newline at end of file\n")
    return lines


def _section(path, old, new):
    """``(diff text, lines added, lines removed, content left out)``."""
    label = _visible(path)
    header = f"diff --git a/{label} b/{label}\n"
    if old is None:
        header += f"new file mode {new[0]}\n"
    elif new is None:
        header += f"deleted file mode {old[0]}\n"
    elif old[0] != new[0]:
        header += f"old mode {old[0]}\nnew mode {new[0]}\n"
    before, after = old[2] if old else b"", new[2] if new else b""
    if before == after:
        return header, 0, 0, False
    if max(len(before), len(after)) <= _FILE_SHOWN and b"\0" not in before + after:
        with contextlib.suppress(UnicodeError):
            body = list(
                difflib.unified_diff(
                    _lines(before),
                    _lines(after),
                    "/dev/null" if old is None else f"a/{label}",
                    "/dev/null" if new is None else f"b/{label}",
                )
            )
            added = sum(line.startswith("+") for line in body[2:])
            removed = sum(line.startswith("-") for line in body[2:])
            return header + "".join(body), added, removed, False
    note = (
        f"Content not shown (binary or large): {len(before)} -> {len(after)} bytes, "
        f"new sha256 {hashlib.sha256(after).hexdigest()}\n"
    )
    return header + note, None, None, True


def _changes(entries, base):
    """``(path, old, new)`` with each side ``(mode, object, content)`` or None."""
    algorithm = "sha1" if len(base) == 40 else "sha256"
    if not 0 < len(entries) <= MAX_ENTRIES:
        raise StageError("artifact")
    changes = []
    for path, old_mode, new_mode, old_oid, new_oid, *encoded in entries:
        sides = []
        for mode, oid, content in zip(
            (old_mode, new_mode), (old_oid, new_oid), encoded
        ):
            data = base64.b64decode(content or "", validate=True)
            if content is not None:
                blob = hashlib.new(algorithm, b"blob %d\0" % len(data) + data)
                if blob.hexdigest() != oid:
                    raise StageError("artifact")
            sides.append(None if mode == "000000" else (mode, oid, data))
        changes.append((path, *sides))
    return changes


def _derive(engine, base):
    """Read the stored combined bundle again, in a fresh sandbox."""
    state = _state(engine)
    if state["base"] != base:
        raise StageError("artifact")
    with _copy(engine, "derive", base) as agent:
        report = _scripted(
            engine,
            agent,
            _DERIVE_SCRIPT,
            [base, str(MAX_CONTENT)],
            [_load(engine, _COMBINED)],
        )
    if report["head"] != state["head"]:
        raise StageError("artifact")
    return state, _changes(report["entries"], base)


def _payload(base, changes):
    return {
        "version": 1,
        "base": base,
        "entries": [
            {
                "path": path,
                "old": old and list(old[:2]),
                "new": new and [new[0], base64.b64encode(new[2]).decode("ascii")],
            }
            for path, old, new in changes
        ],
    }


# ---- the engine's handlers ---------------------------------------------------------------
def _combine(engine, args):
    base, blobs, total = args["base"], [], 0
    for agent_id in args["agents"]:
        result = engine.result(agent_id)
        if result.base != base or result.rewritten:
            raise StageError("artifact")
        if result.commits:
            blobs.append(_bundle(result))
            total += len(blobs[-1])
    if total > _BUNDLE_LIMIT:
        raise StageError("artifact")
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
            [base, json.dumps(state["conflicts"])],
            blobs,
        )
        if report.get("empty"):
            return {"empty": True}
        _keep(engine, agent, report["head"])
    _save(engine, _STATE, json.dumps({**state, "head": report["head"]}).encode())
    return {"head": report["head"]}


def _describe(engine, args):
    state, changes = _derive(engine, args["base"])
    files, flags, blocked, sections, size = [], set(), [], [], 0
    for path, old, new in changes:
        section, added, removed, hidden = _section(path, old, new)
        size += len(section.encode("utf-8"))
        if size > _DIFF_LIMIT:
            raise StageError("artifact")
        sections.append(section)
        shown = _visible(path)[:200]
        status = "A" if old is None else "D" if new is None else "M"
        if status == "M" and (old[0] == "120000") != (new[0] == "120000"):
            status = "T"
        files.append(
            {"path": shown, "status": status, "added": added, "removed": removed}
        )
        for category in factory_result.categories((new or old)[0], path):
            flags.add((shown, category))
        if path.split("/")[-1] == ".gitignore":
            flags.add((shown, "ignore-rules"))  # can hide new files from status
        if hidden:
            flags.add((shown, "not-shown"))
        reason = blocked_reason(
            path, old and old[0], new and new[0], new[2] if new else b""
        )
        if reason:
            blocked.append([shown, reason])
    _save(engine, _SHOWN, "".join(sections).encode("utf-8"))
    _save(engine, _STATE, json.dumps({**state, "described": True}).encode())
    return {
        "head": state["head"],
        "files": files[:200],
        "files_total": len(files),
        "flags": [{"path": p, "category": c} for p, c in sorted(flags)[:100]],
        "flags_total": len(flags),
        "blocked": blocked[:20],
    }


def _diff_page(engine, args):
    text = _load(engine, _SHOWN).decode("utf-8")
    start = args["offset"]
    end = start + _PAGE
    return {"text": text[start:end], "next": end if end < len(text) else None}


def _checkout(engine, agent, *, review):
    state, trusted, shown = _state(engine), "", b""
    if review and state.get("described"):
        trusted, shown = state["base"], _load(engine, _SHOWN)
        if len(shown) <= _INLINE_DIFF:
            shown = b""  # it is in the prompt
    _scripted(engine, agent, _LOAD_SCRIPT, [trusted], [_load(engine, _COMBINED), shown])


def load_bundle(engine, agent, name):
    """Check the combined result out in a freshly created agent copy.

    A resolver, before the result is described, gets the commit with conflict
    markers as it is. A reviewer gets OpenCode setup and instruction files as
    they were at base, and a diff too large for its prompt in
    ``.git/factory-review.diff``.
    """
    if name != "combined":
        raise StageError("artifact")
    _checkout(engine, agent, review=True)


_CHECK_COPIES = {}


def _checks_close(engine, args):
    agent = _CHECK_COPIES.pop((engine.run_dir, args["side"]), None)
    if agent is not None:
        agent.cleanup(keep_result=False)
    return {}


def _checks_open(engine, args):
    """A copy at base, prepared there, then moved to the combined commit.

    Model-written code is checked out only after the registry route is gone.
    """
    side = args["side"]
    if side not in ("head", "base"):
        raise StageError("engine")
    _checks_close(engine, args)
    agent = engine.new_agent(f"check-{side}-{secrets.token_hex(4)}")
    try:
        agent.create(args["base"])
        steps = []
        if args["prepare"]:
            steps = agent.prepare(args["prepare"], timeout=_WORK_TIMEOUT)
        if side == "head":
            _checkout(engine, agent, review=False)
    except BaseException:
        agent.cleanup(keep_result=False)
        raise
    _CHECK_COPIES[engine.run_dir, side] = agent
    return {"prepared": all(step.returncode == 0 for step in steps)}


def _check(engine, args):
    agent = _CHECK_COPIES.get((engine.run_dir, args["side"]))
    if agent is None:
        raise StageError("engine")
    try:
        status, output, _ = agent.run_step(
            args["argv"], timeout=_WORK_TIMEOUT, limit=_TAIL, tail=True
        )
    except factory_agent.AgentError as error:
        if error.code != "step":
            raise
        return {"state": "failed", "exit": None, "output": str(error)}
    tail = output.decode("utf-8", "replace")
    return {
        "state": "timeout" if status is None else "failed" if status else "passed",
        "exit": status,
        "output": "\n".join(_visible(line) for line in tail.split("\n")),
    }


def _apply_stored(engine, args):
    """Write the approved commit's changes into the user's checkout."""
    base = args["base"]
    state, changes = _derive(engine, base)
    if state["head"] != args["head"]:
        raise StageError("artifact")
    payload = _payload(base, changes)
    try:
        apply(os.path.realpath(engine.project), payload, digest(payload))
    except ApplyError as error:
        doubtful = error.code in ("incomplete", "interrupted")
        return {
            "state": "uncertain" if doubtful else "refused",
            "code": error.code,
            "paths": [_visible(path)[:200] for path in error.paths[:20]],
        }
    return {"state": "applied"}


def _recover_apply(engine, args):
    try:
        return recover(os.path.realpath(engine.project))
    except ApplyError as error:
        return {"state": "uncertain", "code": error.code}


def _handler(function):
    def handle(engine, args):
        try:
            return function(engine, args)
        except StageError as error:
            return {"error": error.reason}
        except factory_sandbox.Refused:
            return {"error": "sandbox"}
        except factory_agent.AgentError as error:
            return {"error": "artifact" if error.code == "bundle" else "engine"}

    return handle


HANDLERS = {
    "stage-combine": _handler(_combine),
    "stage-resolved": _handler(_resolved),
    "stage-describe": _handler(_describe),
    "stage-diff": _handler(_diff_page),
    "stage-checks-open": _handler(_checks_open),
    "stage-check": _handler(_check),
    "stage-checks-close": _handler(_checks_close),
    "stage-apply": _handler(_apply_stored),
    "stage-recover": _handler(_recover_apply),
}
