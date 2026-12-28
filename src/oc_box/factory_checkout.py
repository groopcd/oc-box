"""Writing a verified Factory result into the user's checkout.

The coordinator runs this on the host, while a program in the workspace may be
changing anything below the project folder, ``.git`` included. So no Git runs,
every path is opened one component at a time through no link, no existing inode
is written into, and only the host's own journal is followed. The files are
written here, so no attribute, filter or hook is involved, and nothing is staged
or committed. Every file to be replaced must hold exactly its committed content.
Originals are renamed aside and new files linked in, with a journal: a failure
puts the originals back, and ``recover`` does the same after the process was
killed.

``recover`` returns ``state`` (``clean``, ``restored`` or ``applied``), the
``head`` of the apply that was unfinished, which need not be the caller's, the
``kept`` paths that do not hold what they held before it, and ``saved`` (path,
place) pairs of originals set aside in the Git folder.
"""

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import secrets
import signal
import stat
from dataclasses import dataclass

if __package__:
    from . import factory_gitstate as gitstate
    from .factory_writeset import (
        MAX_CONTENT,
        MODES,
        OBJECT,
        blocked_reason,
        link_target,
        parents,
        unsafe_path,
    )
else:
    import factory_gitstate as gitstate
    from factory_writeset import (
        MAX_CONTENT,
        MODES,
        OBJECT,
        blocked_reason,
        link_target,
        parents,
        unsafe_path,
    )


_JOURNAL_LIMIT = 16 * 1024 * 1024
_FILE_LIMIT = 4 * 1024 * 1024 * 1024  # larger ones are not read to compare
# Labels and signatures the kernel makes itself: right to lose with new content.
# Any other ``security.*`` attribute may be an access rule.
_KERNEL_LABELS = ("security.selinux", "security.ima", "security.evm")
_STAGE = "oc-box-apply"  # these three are inside the Git folder
_LOCK = "oc-box-apply.lock"
_SAVED = "oc-box-saved"
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_NEW = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
_OPERATIONS = (
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "rebase-merge",
    "rebase-apply",
)

REASONS = {
    "repository": "The project is not a Git checkout that can be changed here.",
    "index": "A split Git index cannot be checked. Run: "
    "git update-index --no-split-index",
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


# ---- the checkout ---------------------------------------------------------------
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
        if not stat.S_ISREG(current.st_mode) or current.st_size > _FILE_LIMIT:
            return None
        if crlf:
            data = handle.read(2 * MAX_CONTENT + 1)
            if len(data) > 2 * MAX_CONTENT or data.count(b"\n") != data.count(b"\r\n"):
                return None
            add(data.replace(b"\r\n", b"\n"))
        else:
            if algorithm:
                hasher.update(b"blob %d\0" % current.st_size)
            left = current.st_size
            while left and (chunk := handle.read(min(left, 1 << 20))):
                hasher.update(chunk)
                left -= len(chunk)
            if left or handle.read(1):  # it changes while read
                return None
    return "100755" if current.st_mode & 0o100 else "100644", hasher.hexdigest()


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
    return sorted(path for path in new if found.intersection(parents(path)))


def layouts(project, writeset):
    """The write set's paths that would be inside a folder Git treats as a
    repository, judging by the checkout as it is. Empty where it cannot be read;
    apply checks again."""
    gone = {path for path, (_, mode, _) in writeset.entries.items() if mode is None}
    try:
        with _open(project) as root_fd:
            return set(_inside_repository_layouts(root_fd, writeset.entries, gone))
    except OSError:
        return set()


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


def _plan(root_fd, git_fd, forbidden, writeset, index, mounts):
    """Check every precondition. Writes nothing."""
    base, entries, filemode = writeset.base, writeset.entries, writeset.filemode
    gone = {path for path, (_, mode, _) in entries.items() if mode is None}
    algorithm = "sha1" if len(base) == 40 else "sha256"
    device = os.fstat(root_fd).st_dev
    problems, existing, differing = [], {}, []

    def refuse_problems():
        if problems:
            code = problems[0][0]
            raise ApplyError(code, [path for found, path in problems if found == code])

    staged_folders = {p for path in index if path not in gone for p in parents(path)}
    for path, (old, _, _) in sorted(entries.items()):
        if writeset.gitlinks.intersection(parents(path)):
            problems.append(("submodule", path))
            continue
        # The workspace sees something else there, or must not change it.
        if path in mounts or mounts.intersection(parents(path)):
            problems.append(("filesystem", path))
            continue
        expected = [[*old, "0"]] if old else None
        if index.get(path) != expected or (
            old is None
            and (
                path in staged_folders
                or any(p in index and p not in gone for p in parents(path))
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
            elif not _matches(folder, name, *old, algorithm, filemode):
                differing.append(path)
        existing[path] = info

    # A clean checkout may hold the committed lines with CRLF endings.
    crlf = set()
    for path in differing:
        old = entries[path][0]
        with _parent(root_fd, path) as (folder, name):
            if path in writeset.crlf and _matches(
                folder, name, *old, algorithm, filemode, crlf=True
            ):
                crlf.add(path)
            else:
                problems.append(("dirty", path))
    for path in _inside_repository_layouts(root_fd, entries, gone):
        problems.append(("bare", path))
    refuse_problems()

    # Folders emptied by the deletions go away, as Git does on checkout.
    kept = {p for path, (_, mode, _) in entries.items() if mode for p in parents(path)}
    emptied = {p for path in gone for p in parents(path)} - kept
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
        for folder in parents(path):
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
    return _Plan(existing, writes, crlf, groups, make, remove)


def _link_stays(root_fd, path, data, entries, gone, forbidden):
    """A new link must not pass through another link, which could leave the tree."""
    parts, above = link_target(path, data)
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
class Journal:
    """The host's own record of an unfinished apply, in a private folder the
    workspace cannot reach. ``directory`` is an open descriptor of it."""

    def __init__(self, directory, name="apply-journal.json"):
        self.directory, self.name = directory, name

    def read(self):
        try:
            descriptor = os.open(self.name, _READ, dir_fd=self.directory)
        except FileNotFoundError:
            return None
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                raise ApplyError("incomplete")
            data = handle.read(_JOURNAL_LIMIT + 1)
        return _valid_journal(data)

    def write(self, record):
        temporary = self.name + ".tmp"
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=self.directory)
        descriptor = os.open(temporary, _NEW, 0o600, dir_fd=self.directory)
        with os.fdopen(descriptor, "w") as handle:
            json.dump(record, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(
            temporary,
            self.name,
            src_dir_fd=self.directory,
            dst_dir_fd=self.directory,
        )
        os.fsync(self.directory)

    def remove(self):
        # Best effort: it says how an apply ended, which this must not change.
        with contextlib.suppress(OSError):
            os.unlink(self.name, dir_fd=self.directory)
            os.fsync(self.directory)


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
def _locked(project, check_root=None):
    """``(root_fd, git_fd, forbidden)``, with no other apply on the checkout.

    ``check_root`` says whether the opened folder is the one meant. The Git
    folder must be a real folder inside it: a file or link there would let the
    workspace choose where this process writes.
    """
    if (
        type(project) is not str
        or not os.path.isabs(project)
        or os.path.realpath(project) != project
    ):
        raise ApplyError("repository")
    try:
        with _open(project) as root_fd:
            if check_root is not None and not check_root(root_fd):
                raise ApplyError("repository")
            try:
                git_fd = os.open(".git", _DIR, dir_fd=root_fd)
            except OSError:
                raise ApplyError("repository") from None
            try:
                if gitstate.exists(git_fd, "commondir"):  # a linked worktree
                    raise ApplyError("repository")
                forbidden = {_identity(os.fstat(git_fd))}
                lock = _acquire(git_fd)
                try:
                    yield root_fd, git_fd, forbidden
                finally:
                    with contextlib.suppress(OSError):
                        os.unlink(_LOCK, dir_fd=git_fd)  # while still holding it
                    os.close(lock)
            finally:
                os.close(git_fd)
    except OSError:
        raise ApplyError("failed") from None


def _write_journal(stage_fd, journal):
    """The copy in the checkout, which a release from before the host's own
    journal reads."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink("journal.tmp", dir_fd=stage_fd)
    descriptor = os.open("journal.tmp", _NEW | os.O_NOFOLLOW, 0o600, dir_fd=stage_fd)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(journal, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.rename("journal.tmp", "journal", src_dir_fd=stage_fd, dst_dir_fd=stage_fd)
    os.fsync(stage_fd)


def _read_journal(git_fd):
    """The checkout's journal of an unfinished apply, or None."""
    try:
        with _open(_STAGE, git_fd) as stage_fd:
            with os.fdopen(os.open("journal", _READ, dir_fd=stage_fd), "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    raise ApplyError("incomplete")
                data = handle.read(_JOURNAL_LIMIT + 1)
    except FileNotFoundError:
        return None
    return _valid_journal(data)


def _valid_journal(data):
    try:  # rollback reads nothing that is not checked here
        if len(data) > _JOURNAL_LIMIT:
            raise ValueError
        journal = json.loads(data)
        paths = [*journal["make"], *journal["remove"]]
        for op in journal["ops"]:
            paths.append(op["path"])
            for side in (op["old"], op["new"]):
                if side is not None and not (
                    side[0] in MODES and OBJECT.fullmatch(side[1])
                ):
                    raise ValueError
            if type(op["crlf"]) is not bool:
                raise ValueError
        if (
            journal["state"] not in ("applying", "committed")
            or type(journal["filemode"]) is not bool
            or not (journal["head"] is None or OBJECT.fullmatch(journal["head"]))
            or any(unsafe_path(path) for path in paths)
        ):
            raise ValueError
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        RecursionError,
    ):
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


def _differing(root_fd, journal):
    """The paths of an undone apply that do not hold what they held before it.

    The originals were set aside inside the checkout, where the workspace can
    remove them, so a rollback alone is not proof.
    """
    for op in journal["ops"]:
        old = op["old"]
        try:
            with _parent(root_fd, op["path"]) as (folder, name):
                if old:
                    algorithm = "sha1" if len(old[1]) == 40 else "sha256"
                    same = _matches(
                        folder,
                        name,
                        *old,
                        algorithm,
                        journal["filemode"],
                        crlf=op["crlf"],
                    )
                else:
                    info = _lstat(folder, name)
                    same = info is None or stat.S_ISDIR(info.st_mode)
        except (FileNotFoundError, NotADirectoryError):
            same = old is None
        except OSError:
            same = False
        if not same:
            yield op["path"]


def _stage(root_fd, git_fd, entries, plan, ops):
    """Prepare the new files; ``{number: (device, inode)}`` of what was made."""
    made = {}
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
                    made[number] = _identity(_lstat(new_fd, str(number)))
                    continue
                executable = mode == "100755"
                descriptor = os.open(
                    str(number), _NEW, 0o777 if executable else 0o666, dir_fd=new_fd
                )
                with os.fdopen(descriptor, "wb") as handle:
                    made[number] = _identity(os.fstat(handle.fileno()))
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
    return made


def _require_hard_links(stage_fd):
    """Without them a new file could not be added without risking an overwrite."""
    os.close(os.open("probe", _NEW, 0o600, dir_fd=stage_fd))
    try:
        os.link("probe", "linked", src_dir_fd=stage_fd, dst_dir_fd=stage_fd)
        os.unlink("linked", dir_fd=stage_fd)
    except OSError:
        raise ApplyError("filesystem") from None
    finally:
        os.unlink("probe", dir_fd=stage_fd)


def _require_base(git_fd, base):
    try:
        found = gitstate.head(git_fd, len(base))
    except gitstate.GitStateError:
        raise ApplyError("repository") from None
    if found != base:
        raise ApplyError("moved")


def _write(root_fd, git_fd, base, journal, made):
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

        def not_written():
            """The paths that do not hold what this apply was to leave there.

            Compared with the files made here: the staging folder is in the
            checkout, where another file can take a staged one's place.
            """
            for number, op in ops:
                path = op["path"]
                try:
                    with _parent(root_fd, path) as (folder, name):
                        info = _lstat(folder, name)
                        if op["new"]:
                            good = (
                                info is not None
                                and _identity(info) == made[number]
                                and not info.st_mode & 0o7000
                                and _matches(folder, name, *op["new"], None, filemode)
                            )
                        else:
                            good = info is None or (
                                stat.S_ISDIR(info.st_mode) and path in journal["make"]
                            )
                except (FileNotFoundError, NotADirectoryError):
                    good = not op["new"]
                except OSError:
                    good = False
                if not good:
                    yield path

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
        _require_base(git_fd, base)
        nothing_changed()
        if changed := list(not_written()):
            raise ApplyError("kept", changed)


def apply(project, writeset, *, journal, head=None, check_root=None, mounts=()):
    """Write the verified ``writeset`` into the checkout's working tree.

    ``journal`` is the host's ``Journal``; ``head`` names the result for a later
    ``recover``; ``mounts`` are the paths in the project that the workspace has
    mounted something else at. Raises ApplyError with the checkout as it was,
    except: ``kept`` when files changed while applying were left as they are, and
    ``incomplete`` when ``recover`` is needed.
    """
    base, entries = writeset.base, writeset.entries
    blocked = []
    for path, (old, mode, data) in sorted(entries.items()):
        if code := blocked_reason(path, old and old[0], mode, data):
            blocked.append((code, path))
    if blocked:
        code = blocked[0][0]
        raise ApplyError(code, [path for found, path in blocked if found == code])

    with _locked(project, check_root) as (root_fd, git_fd, forbidden):
        for found in (journal.read(), _read_journal(git_fd)):
            if found is not None and found["state"] != "committed":
                raise ApplyError("interrupted")
        journal.remove()
        _discard(git_fd)
        _require_base(git_fd, base)
        if any(gitstate.exists(git_fd, name) for name in _OPERATIONS):
            raise ApplyError("operation")
        if os.fstat(git_fd).st_dev != os.fstat(root_fd).st_dev:
            raise ApplyError("filesystem")
        try:
            index = gitstate.index(git_fd, len(base))
        except gitstate.GitStateError as error:
            raise ApplyError("index" if error.split else "repository") from None
        plan = _plan(root_fd, git_fd, forbidden, writeset, index, frozenset(mounts))
        record = {
            "state": "applying",
            "id": secrets.token_hex(16),  # tells this staging folder from others
            "head": head,
            "filemode": writeset.filemode,
            "ops": [
                {
                    "path": path,
                    "old": old and list(old),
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
        committed = {**record, "state": "committed"}
        # A journal that could not be read back would block recovery.
        if len(json.dumps(committed)) > _JOURNAL_LIMIT:
            raise ApplyError("limit")
        touching = False
        try:
            made = _stage(root_fd, git_fd, entries, plan, record["ops"])
            journal.write(record)
            with _open(_STAGE, git_fd) as stage_fd:
                _write_journal(stage_fd, record)
            touching = True  # from here the checkout may differ
            _write(root_fd, git_fd, base, record, made)
            journal.write(committed)
            with _open(_STAGE, git_fd) as stage_fd:
                _write_journal(stage_fd, committed)
        except BaseException as error:
            with _uninterrupted():
                if not touching:
                    _discard(git_fd)
                    journal.remove()
                else:  # from memory, whatever happened to the files on disk
                    undone = _undo(root_fd, git_fd, record)
                    journal.remove()
                    kept = undone.edited + [path for path, _ in undone.saved]
                    if isinstance(error, ApplyError) and error.code == "kept":
                        kept += error.paths
                    if kept:
                        raise ApplyError("kept", sorted(set(kept))) from None
            if isinstance(error, ApplyError) or not isinstance(error, Exception):
                raise
            raise ApplyError("failed") from None
        _discard(git_fd)
        journal.remove()
    return {
        "state": "applied",
        "written": sorted(p for p, (_, mode, _) in entries.items() if mode),
        "removed": sorted(p for p, (_, mode, _) in entries.items() if not mode),
    }


def recover(project, *, journal=None, check_root=None):
    """Finish an apply that did not: restore the originals, or tidy up.

    Only on explicit request, never as part of another call; calling again is
    safe. With ``journal``, the host's, only that record is followed, and None is
    returned when the checkout holds a journal the workspace must act on first:
    there is no record of the host's, or the staging folder is another apply's.
    Without, the checkout's own is followed: for the engine only. Raises
    ApplyError.
    """
    with _locked(project, check_root) as (root_fd, git_fd, _):
        if journal is None:
            record = _read_journal(git_fd)
        else:
            record = journal.read()
            if _holds_journal(git_fd) and (
                record is None or _another_apply(git_fd, record)
            ):
                return None
        head = record and record["head"]
        result = {"state": "clean", "head": head, "kept": [], "saved": []}
        if record is None or record["state"] == "committed":
            result["state"] = "clean" if record is None else "applied"
            _discard(git_fd)
        else:
            with _uninterrupted():
                undone = _Undone([], [], [], [])
                stage = _lstat(git_fd, _STAGE)
                # Without it an older release recovered, or it was removed.
                if stage is not None and stat.S_ISDIR(stage.st_mode):
                    undone = _undo(root_fd, git_fd, record)
                kept = set(undone.replaced + undone.edited)
                if journal is not None:
                    kept.update(_differing(root_fd, record))
                    kept.difference_update(path for path, _ in undone.saved)
            result = {
                "state": "restored",
                "head": head,
                "kept": sorted(kept),
                "saved": undone.saved,
            }
        if journal is not None:
            journal.remove()
    return result


def _another_apply(git_fd, record):
    """Whether the staging folder is that of another, unfinished apply, as after
    an older release ran one: this record's numbers would name its files."""
    try:
        found = _read_journal(git_fd)
    except (ApplyError, OSError):
        return False  # damaged: the host's record stands
    return (
        found is not None
        and found["state"] != "committed"
        and found.get("id") != record.get("id")
    )


def _holds_journal(git_fd):
    try:
        with _open(_STAGE, git_fd) as stage_fd:
            return _lstat(stage_fd, "journal") is not None
    except OSError:
        return False
