"""Writing a verified Factory result into the user's checkout.

The coordinator runs this on the host, while a program in the workspace may be
changing anything below the project folder, ``.git`` included. So no Git runs,
every path is opened one component at a time through no link and onto no other
mount, no existing inode is written into, and only the host's own journal is
followed. The files are written here, so no attribute, filter or hook is
involved, and nothing is staged or committed. Every file to be replaced must hold
exactly its committed content. Originals are renamed aside, onto nothing, and
new files linked in, with a journal: a failure puts the originals back, and
``recover`` does the same after the process was killed. Success is recorded once
the folders are synced.

``recover`` returns ``state`` (``clean``, ``restored`` or ``applied``), the
``head`` of the apply that was unfinished, which need not be the caller's, the
``kept`` paths that do not hold what they held before it, and ``saved`` (path,
place) pairs of originals set aside in the Git folder.
"""

import array
import bisect
import collections
import collections.abc
import contextlib
import ctypes
import errno
import fcntl
import functools
import hashlib
import itertools
import json
import os
import re
import secrets
import signal
import stat
import sys
from dataclasses import dataclass

if __package__:
    from . import factory_gitstate as gitstate
    from . import factory_result
    from .factory_writeset import (
        MAX_CONTENT,
        MAX_ENTRIES,
        MODES,
        OBJECT,
        blocked_reason,
        each_folder,
        link_target,
        parents,
        too_many_folders,
        unsafe_path,
    )
else:
    import factory_gitstate as gitstate
    import factory_result
    from factory_writeset import (
        MAX_CONTENT,
        MAX_ENTRIES,
        MODES,
        OBJECT,
        blocked_reason,
        each_folder,
        link_target,
        parents,
        too_many_folders,
        unsafe_path,
    )


# Every path shows at least twice in a diff of DIFF_LIMIT, so those of a result
# take 4 MiB at most. With folders by number that holds its journal, escaped.
_JOURNAL_LIMIT = 64 * 1024 * 1024
_CRLF_BYTES = 2 * MAX_CONTENT  # all old content, were every line ending CRLF
_CHECKED_BYTES = 8 * 1024 * 1024  # of the workspace's journal, parsed on the host
_PLAIN_LIMIT = 16 * 1024 * 1024  # the largest journal a release from before reads
_DEPTHS = 64  # more than the parts of any folder above a safe path
# The workspace can write the journal in the checkout and add to the staging
# folder. These are all an apply can put there.
_MOST_FOLDERS = MAX_ENTRIES * (_DEPTHS - 1)  # above its files, in a record
_MOST_STAGED = 2 * MAX_ENTRIES  # names in a folder: one a file, and as many again
# How the journal in the checkout begins, as written here and by earlier releases.
_OPENING = re.compile(
    rb'\{"state": "(applying|writing|committed)"(?:, "id": "([0-9a-f]{32})")?[,}]'
)
_CHUNK = 1 << 20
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
_RENAME_NOREPLACE = 1
_RENAMEAT2 = {"x86_64": 316, "aarch64": 276}  # for a libc without the wrapper
_NO_SUCH_RENAME = (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP)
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
    "filesystem": "The affected files cannot be replaced safely: they have "
    "another owner, or are on another filesystem or mount.",
    "attributes": "Access rules or attributes of the files could not be kept.",
    "limit": "The changes are too large or too deeply nested to apply safely.",
    "large": "A file to be changed is over 256 MiB in your checkout, too large to "
    "compare.",
    "busy": "Another apply is running on this checkout.",
    "memory": "Git needed more memory on the checkout than Factory allows it.",
    "time": "Git took longer on the checkout than Factory allows it.",
    "interrupted": "An earlier apply did not finish. Recover it first.",
    "failed": "The changes could not be written. The checkout was left as it was.",
    "kept": "Files changed during apply were kept. Compare them with HEAD.",
    "incomplete": "Some files could not be put back. Recover the apply.",
    "stuck": "This filesystem cannot move a file without replacing another, so "
    "the apply is not fully undone. Your originals are kept in oc-box-apply "
    "inside the Git folder.",
}


class ApplyError(Exception):
    def __init__(self, code, paths=()):
        self.code, self.paths = code, list(paths)
        super().__init__(REASONS[code])


# ---- the checkout ---------------------------------------------------------------
def _mount(descriptor):
    """The ID of the mount ``descriptor`` was reached through; OSError where it
    cannot be told."""
    with open(f"/proc/self/fdinfo/{descriptor}", "rb") as lines:
        for line in lines:
            name, _, value = line.partition(b":")
            if name == b"mnt_id":
                return int(value)
    raise OSError(errno.EXDEV, "the mount cannot be told")


def _same_mount(descriptor, dir_fd):
    """Refuse what is on another mount than ``dir_fd``, the folder holding it.
    A bind mount of the same filesystem keeps the device number, and Podman
    lists only the mounts it made."""
    if _mount(descriptor) != _mount(dir_fd):
        raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))


def _child(name, dir_fd):
    """A folder in ``dir_fd``, opened through no link and onto no other mount."""
    descriptor = os.open(name, _DIR, dir_fd=dir_fd)
    try:
        _same_mount(descriptor, dir_fd)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


@contextlib.contextmanager
def _open(path, dir_fd=None):
    """The checkout itself by its ``path``, or a folder in ``dir_fd``."""
    descriptor = os.open(path, _DIR) if dir_fd is None else _child(path, dir_fd)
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
            child = _child(folder, descriptor)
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


# ---- moving and syncing ---------------------------------------------------------
def _libc():
    return ctypes.CDLL(None, use_errno=True)


def _rename_noreplace(source_fd, name, target_fd, new_name):
    """``renameat2`` with ``RENAME_NOREPLACE``; OSError where libc, kernel or
    filesystem has no such rename."""
    libc = _libc()
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        number = _RENAMEAT2.get(os.uname().machine)
        if number is None or sys.maxsize < 2**32:
            raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS))
        rename = functools.partial(libc.syscall, number)
    names = os.fsencode(name), os.fsencode(new_name)
    if rename(source_fd, names[0], target_fd, names[1], _RENAME_NOREPLACE):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), name)


def _move(source_fd, name, target_fd, new_name, *, exact=True):
    """Rename, never onto anything: FileExistsError where ``new_name`` is taken.
    Where that cannot be promised, this refuses. Only the workspace's own writer
    and its recovery pass ``exact=False``, to look at the name first and rename
    plainly; nothing the host does may."""
    try:
        _rename_noreplace(source_fd, name, target_fd, new_name)
    except OSError as error:
        if exact or error.errno not in _NO_SUCH_RENAME:
            raise
        if _lstat(target_fd, new_name) is not None:
            taken = os.strerror(errno.EEXIST)
            raise FileExistsError(errno.EEXIST, taken, new_name) from None
        os.rename(name, new_name, src_dir_fd=source_fd, dst_dir_fd=target_fd)


def _names(folder_fd, most):
    """The names in a folder of the staging area. OSError where there are more
    than ``most``: nothing is then done with it, and what it holds stays."""
    with os.scandir(folder_fd) as found:
        names = [entry.name for entry in itertools.islice(found, most + 1)]
    if len(names) > most:
        raise OSError(errno.E2BIG, "too many files in the staging folder")
    return names


def _sync_staging(git_fd):
    """The staging folder, what is set aside in it and the folder holding it."""
    with contextlib.suppress(FileNotFoundError), _open(_STAGE, git_fd) as stage_fd:
        for part in ("held", "new", "old", "dirs"):
            with contextlib.suppress(FileNotFoundError), _open(part, stage_fd) as sub:
                if part == "dirs":  # an emptied folder set aside lost its own too
                    for name in _names(sub, _MOST_FOLDERS):
                        with contextlib.suppress(NotADirectoryError):
                            with _open(name, sub) as emptied:
                                os.fsync(emptied)
                os.fsync(sub)
        os.fsync(stage_fd)
    os.fsync(git_fd)


# ---- folders ---------------------------------------------------------------------
class _Folders(collections.abc.Sequence):
    """Folders above the files of an apply, each held as a number: its file's in
    ``paths`` times ``_DEPTHS``, plus how many parts of that path it is. Their
    names are made as they are asked for: with 63 above each file, those of one
    result take gigabytes."""

    def __init__(self, paths, refs=()):
        self.paths, self.refs = paths, array.array("q", refs)

    def __len__(self):
        return len(self.refs)

    def __getitem__(self, index):
        return self.name(self.refs[index])

    def name(self, ref):
        number, depth = divmod(ref, _DEPTHS)
        return "/".join(self.paths[number].split("/", depth)[:depth])


def _first_below(paths, folder):
    """Where the first of the sorted ``paths`` below ``folder`` is, or None."""
    at = bisect.bisect_left(paths, folder + "/")
    return at if at < len(paths) and paths[at].startswith(folder + "/") else None


def _by_depth(folders):
    """The indexes of ``folders``, those nearest the top first."""
    return sorted(range(len(folders)), key=lambda index: folders[index].count("/"))


def _sync(root_fd, git_fd, record):
    """Make what was added, moved or removed survive a power cut: in the staging
    folder, and in every folder above a path of the apply ``record`` is of. One
    that is gone, or is no folder now, is recorded in the folder above it."""
    _sync_staging(git_fd)
    # Every folder an apply made or removed is above one of its files.
    paths = sorted(op["path"] for op in record["ops"])
    folders = (folder for _, _, folder in each_folder(paths))
    for folder in itertools.chain([""], folders):
        with contextlib.suppress(FileNotFoundError, NotADirectoryError):
            inside = f"{folder}/_" if folder else "_"
            with _parent(root_fd, inside) as (descriptor, _):
                os.fsync(descriptor)


def _identity(info):
    return info.st_dev, info.st_ino


def _fingerprint(dir_fd, name, info, algorithm=None, crlf=False, most=2 * MAX_CONTENT):
    """``(mode, digest)`` of a file or link; the Git blob ID given an algorithm.

    With ``crlf`` the digest is of the content with LF line endings, and None
    unless every line ends in CRLF. None also for a file of over ``most`` bytes.
    """
    if stat.S_ISLNK(info.st_mode):
        return _link_digest(os.readlink(name, dir_fd=dir_fd), algorithm)
    if not stat.S_ISREG(info.st_mode):
        return None
    with os.fdopen(os.open(name, _READ, dir_fd=dir_fd), "rb") as handle:
        return _file_digest(handle, algorithm, crlf, most)


def _link_digest(target, algorithm):
    data = os.fsencode(target)
    hasher = hashlib.new(algorithm or "sha256")
    if algorithm:
        hasher.update(b"blob %d\0" % len(data))
    hasher.update(data)
    return "120000", hasher.hexdigest()


def _file_digest(handle, algorithm, crlf, most=2 * MAX_CONTENT):
    hasher = hashlib.new(algorithm or "sha256")
    current = os.fstat(handle.fileno())
    # Git or apply wrote what can match: at most this, with CRLF endings.
    if not stat.S_ISREG(current.st_mode) or current.st_size > most:
        return None
    if crlf:
        if not _hash_as_lf(handle, hasher, algorithm, current.st_size):
            return None
    else:
        if algorithm:
            hasher.update(b"blob %d\0" % current.st_size)
        left = current.st_size
        while left and (chunk := handle.read(min(left, _CHUNK))):
            hasher.update(chunk)
            left -= len(chunk)
        if left or handle.read(1):  # it changes while read
            return None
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


def _converts(data):
    """Whether writing ``data`` with CRLF line endings changes it."""
    return b"\n" in data and b"\0" not in data and b"\r" not in data


def _matches(
    dir_fd,
    name,
    mode,
    expected,
    algorithm,
    filemode=True,
    crlf=False,
    most=2 * MAX_CONTENT,
):
    info = _lstat(dir_fd, name)
    found = (
        None
        if info is None
        else _fingerprint(dir_fd, name, info, algorithm, crlf=crlf, most=most)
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
            child = _child(folder, descriptor)
            os.close(descriptor)
            descriptor = child
            # The Git folder under any name, or another repository.
            if _identity(os.fstat(descriptor)) in forbidden:
                raise ApplyError("unsafe", [path])
            if _lstat(descriptor, ".git") is not None:
                raise ApplyError("submodule", [path])
        info = _lstat(descriptor, name)
        if info is not None:
            if _identity(info) in forbidden:
                raise ApplyError("unsafe", [path])
            flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
            pin = os.open(name, flags, dir_fd=descriptor)
            try:
                _same_mount(pin, descriptor)  # a file can be mounted over too
            finally:
                os.close(pin)
        return info
    finally:
        os.close(descriptor)


def _in_the_way(root_fd, path):
    """The first folder of ``path`` at whose name something else stands, or None.
    What lies beyond it was not looked at, so it is not known to be gone."""
    parts = path.split("/")
    descriptor = os.dup(root_fd)
    try:
        for index, folder in enumerate(parts[:-1]):
            info = _lstat(descriptor, folder)
            if info is None:
                return None
            if not stat.S_ISDIR(info.st_mode):
                return "/".join(parts[: index + 1])
            child = _child(folder, descriptor)
            os.close(descriptor)
            descriptor = child
        return None
    finally:
        os.close(descriptor)


def _repository_layout(names):
    """Git runs commands configured in such a folder as soon as it is used there."""
    return "head" in names and ("commondir" in names or {"objects", "refs"} <= names)


def _inside_repository_layouts(root_fd, entries, gone):
    """New or changed paths below a folder that would look like a repository.
    Names are compared as a filesystem that folds case may read them."""
    new = []  # (path as compared, path)
    for path, (_, mode, _) in entries.items():
        if mode:
            key = factory_result.plain_path(path)
            new.append((path if key == path else key, path))
    new.sort()
    keys = [key for key, _ in new]
    above, found = [], set()  # ``above``: (folder, spellings, names) of that at hand

    def judge(depth):
        while len(above) > depth:
            folder, spellings, names = above.pop()
            for spelled in spellings:
                with contextlib.suppress(OSError):
                    with _parent(root_fd, spelled + "/_") as (descriptor, _):
                        names |= {
                            factory_result.fs_name(name)
                            for name in os.listdir(descriptor)
                            if f"{spelled}/{name}" not in gone
                        }
            if _repository_layout(names):
                at = bisect.bisect_left(keys, folder + "/")
                while at < len(keys) and keys[at].startswith(folder + "/"):
                    found.add(new[at][1])
                    at += 1

    for key, path in new:
        keep = 0
        while keep < len(above) and key.startswith(above[keep][0] + "/"):
            keep += 1
        judge(keep)  # nothing further on is below the others
        folded, parts = key.split("/"), path.split("/")
        for depth in range(1, len(parts)):
            if depth > len(above):
                above.append(("/".join(folded[:depth]), set(), set()))
            above[depth - 1][1].add("/".join(parts[:depth]))
            above[depth - 1][2].add(folded[depth])
    judge(0)
    return sorted(found)


def line_endings(project, writeset, *, filemode=True):
    """The paths apply would write with CRLF line endings, as the checkout is
    now: their bytes then differ from what the diff shows. They hold the
    committed content with CRLF, among those the workspace says Git checks out
    so. Without ``filemode``, an executable bit that differs does not matter."""
    found, left = set(), _CRLF_BYTES
    algorithm = "sha1" if len(writeset.base) == 40 else "sha256"
    with contextlib.suppress(OSError), _open(project) as root_fd:
        for path in sorted(writeset.crlf):
            old, mode, data = writeset.entries[path]
            if not old or mode in (None, "120000") or not _converts(data):
                continue
            with contextlib.suppress(OSError), _parent(root_fd, path) as (folder, name):
                info = _lstat(folder, name)
                if info is None or info.st_size > left:
                    continue  # it cannot be the old content, which is limited
                left -= info.st_size
                most = info.st_size  # no more is read, should it grow meanwhile
                if not _matches(
                    folder, name, *old, algorithm, filemode, most=most
                ) and _matches(
                    folder, name, *old, algorithm, filemode, crlf=True, most=most
                ):
                    found.add(path)
    return frozenset(found)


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


def _kept_attributes(source):
    """``(group, mode, attributes)`` a replacement of ``source`` is to have, or
    refuse."""
    try:
        before = os.fstat(source)
        if any(  # Samba or Smack rules, or capabilities: neither lost nor granted
            name.startswith("security.") and name not in _KERNEL_LABELS
            for name in _attribute_names(source)
        ):
            raise ApplyError("attributes")
        return before.st_gid, stat.S_IMODE(before.st_mode), _attributes(source)
    except OSError:
        raise ApplyError("attributes") from None


def _keep_attributes(kept, target):
    """Give a replacement the original's group, ACL and attributes, or refuse."""
    group, mode, wanted = kept
    try:
        present = _attributes(target)
        # Shared groups often cannot be named here. Losing one changes nobody's
        # access only if the group had exactly what everyone else has.
        if not _set_group(target, group) and (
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
    entries: dict  # the write set's
    converted: set  # paths whose new content is written with CRLF
    crlf: set  # paths checked out with CRLF
    groups: dict  # path: group a new file must get
    make: list
    remove: list
    folders: dict  # removed folder: [mode, group] to make it again with

    def written(self, path):
        """The exact bytes to write. A converted copy is made each time, so that
        no two of them are held."""
        data = self.entries[path][2]
        return data.replace(b"\n", b"\r\n") if path in self.converted else data


def _plan(
    root_fd,
    git_fd,
    forbidden,
    writeset,
    index,
    mounts,
    confirmed,
    filemode=True,
    moved_whole=False,
):
    """Check every precondition. Writes nothing. ``confirmed`` are the paths
    that were said to be written with CRLF. ``moved_whole``: removed folders are
    set aside as they are, so nothing of theirs has to be made again."""
    base, entries = writeset.base, writeset.entries
    gone = {path for path, (_, mode, _) in entries.items() if mode is None}
    algorithm = "sha1" if len(base) == 40 else "sha256"
    device = os.fstat(root_fd).st_dev
    problems, existing, differing = [], {}, []

    def refuse_problems():
        if problems:
            code = problems[0][0]
            raise ApplyError(code, [path for found, path in problems if found == code])

    # Sorted, to see what is below a path without spelling out the folders of
    # every staged path: the workspace writes the index, and sets no limit.
    staged = sorted(path for path in index if path not in gone)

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
                _first_below(staged, path) is not None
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
            elif stat.S_ISREG(info.st_mode) and info.st_size > 2 * MAX_CONTENT:
                problems.append(("large", path))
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
    converted = {
        path
        for path in crlf
        if entries[path][1] not in (None, "120000") and _converts(entries[path][2])
    }
    # The checkout's line endings changed since the bytes were confirmed.
    problems.extend(("dirty", path) for path in sorted(converted ^ confirmed))
    refuse_problems()

    # Folders emptied by the deletions go away, as Git does on checkout.
    paths = sorted(entries)  # the order of the journal's ops
    numbers = [number for number, path in enumerate(paths) if path in gone]
    deleted = [paths[number] for number in numbers]
    live = [path for path in paths if path not in gone]
    emptied = [[] for _ in range(_DEPTHS)]
    for at, depth, folder in each_folder(deleted):
        if _first_below(live, folder) is None:
            emptied[depth].append(numbers[at] * _DEPTHS + depth)
    remove, folders, removed = _Folders(paths), [], set()

    def goes(folder):
        at = _first_below(deleted, folder)
        return (
            at is not None and numbers[at] * _DEPTHS + folder.count("/") + 1 in removed
        )

    for ref in itertools.chain.from_iterable(reversed(emptied)):
        folder = remove.name(ref)
        with _parent(root_fd, folder) as (above, name):
            info = _lstat(above, name)
            if info is None or not stat.S_ISDIR(info.st_mode):
                continue
            with _open(name, above) as descriptor:
                inside = [f"{folder}/{child}" for child in os.listdir(descriptor)]
                attributes = set(_attribute_names(descriptor))
        if all(child in gone or goes(child) for child in inside):
            # A rollback makes it again, which can give it nothing else.
            if not moved_whole and info.st_uid != os.geteuid():
                problems.append(("filesystem", folder))
            elif not moved_whole and attributes - set(_KERNEL_LABELS):
                problems.append(("attributes", folder))
            remove.refs.append(ref)
            removed.add(ref)
            folders.append(info.st_gid << 12 | stat.S_IMODE(info.st_mode))

    make, groups = [[] for _ in range(_DEPTHS)], {}
    # The links this apply makes, however a folding filesystem may spell them.
    links = collections.Counter(
        factory_result.plain_path(path)
        for path, (_, mode, _) in entries.items()
        if mode == "120000"
    )
    before_path, missing = "", _DEPTHS  # the new file before, and from which depth
    for number, path in enumerate(paths):
        old, mode, data = entries[path]
        if not mode:
            continue
        nearest, made = "", _DEPTHS  # the deepest folder that already exists
        for depth, folder in enumerate(parents(path), 1):
            if depth >= missing and before_path.startswith(folder + "/"):
                made = min(made, depth)  # to be made for the file before
                continue
            info = _walk(root_fd, folder, gone, forbidden)
            if info is None or folder in gone:
                make[depth].append(number * _DEPTHS + depth)
                made = min(made, depth)
                continue
            if info.st_dev != device:
                problems.append(("filesystem", path))
            nearest = folder
        before_path, missing = path, made
        info = _walk(root_fd, path, gone, forbidden)
        if info is not None and stat.S_ISDIR(info.st_mode) and not goes(path):
            problems.append(("untracked", path))
        if mode == "120000" and not _link_stays(
            root_fd, path, data, links, gone, forbidden
        ):
            problems.append(("symlink", path))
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
    make = _Folders(paths, itertools.chain.from_iterable(make))
    return _Plan(existing, entries, converted, crlf, groups, make, remove, folders)


def _link_stays(root_fd, path, data, links, gone, forbidden):
    """A new link must not pass through another link, which could leave the tree."""
    parts, above = link_target(path, data)
    own = factory_result.plain_path(path)
    for end in range(above + 1, len(parts) + 1):
        step = "/".join(parts[:end])
        spelled = factory_result.plain_path(step)
        # ``Readme -> README`` is no link through itself where case tells names apart.
        if step == path or links[spelled] > (spelled == own):
            return False
        if step in gone:
            continue
        try:
            info = _walk(root_fd, step, gone, forbidden)
        except (ApplyError, OSError):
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
            # read(n) sets all n bytes aside, so ask for no more than there is.
            data = handle.read(min(info.st_size, _JOURNAL_LIMIT) + 1)
        return _valid_journal(data)

    def write(self, record):
        temporary = self.name + ".tmp"
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=self.directory)
        descriptor = os.open(temporary, _NEW, 0o600, dir_fd=self.directory)
        with os.fdopen(descriptor, "w") as handle:
            json.dump(_by_number(record), handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(
            temporary,
            self.name,
            src_dir_fd=self.directory,
            dst_dir_fd=self.directory,
        )
        os.fsync(self.directory)

    def note(self, number, identity):
        """Record a file the apply is about to make, before it has a name."""
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        first = _lstat(self.directory, self.name + ".made") is None
        descriptor = os.open(self.name + ".made", flags, 0o600, dir_fd=self.directory)
        with os.fdopen(descriptor, "w") as handle:
            handle.write("%d %d %d\n" % (number, *identity))
            handle.flush()
            os.fsync(handle.fileno())
        if first:
            os.fsync(self.directory)

    def made(self):
        """``{number: (device, inode)}`` of the recorded files."""
        try:
            descriptor = os.open(self.name + ".made", _READ, dir_fd=self.directory)
        except FileNotFoundError:
            return {}
        found = {}
        with os.fdopen(descriptor, "rb") as handle:
            for line in handle:
                with contextlib.suppress(ValueError):
                    if line.endswith(b"\n"):  # whole ones
                        number, device, inode = map(int, line.split())
                        found[number] = device, inode
        return found

    def remove(self):
        # Best effort: it says how an apply ended, which this must not change.
        with contextlib.suppress(OSError):
            removed = False
            for name in (self.name, self.name + ".made"):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(name, dir_fd=self.directory)
                    removed = True
            if removed:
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
def _closing(descriptor):
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _inside(root_fd, project, folder):
    """``folder``, opened from the project's root through no link and onto no
    other mount. Its links are resolved first, and one that leads out of the
    project is refused: the workspace must not say where outside it is written."""
    found = os.path.realpath(folder)
    if not found.startswith(project + os.sep):
        raise ApplyError("repository")
    descriptor = os.dup(root_fd)
    try:
        for name in found[len(project) + 1 :].split(os.sep):
            child = _child(name, descriptor)
            os.close(descriptor)
            descriptor = child
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


@contextlib.contextmanager
def _locked(project, check_root=None, git=None):
    """``(root_fd, git_fd, forbidden)``, with no other apply on the checkout.

    ``check_root`` says whether the opened folder is the one meant. The Git
    folder must be a real folder inside it: a file or link there would let the
    workspace choose where this process writes. The workspace's own writer
    passes ``git``, which says where its Git folder is, as releases before the
    host's writer asked; that folder and the common one must be in the project.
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
                if git is None:
                    git_fd = os.open(".git", _DIR, dir_fd=root_fd)
                else:
                    git_fd = _inside(root_fd, project, git.folder)
            except OSError:
                raise ApplyError("repository") from None
            try:
                forbidden = {_identity(os.fstat(git_fd))}
                if git is None:
                    try:
                        _same_mount(git_fd, root_fd)
                    except OSError:
                        raise ApplyError("filesystem") from None
                    if gitstate.exists(git_fd, "commondir"):  # a linked worktree
                        raise ApplyError("repository")
                else:
                    with _closing(_inside(root_fd, project, git.common)) as common:
                        forbidden.add(_identity(os.fstat(common)))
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


def _by_number(record):
    """The record as written, its folders as numbers."""
    written = {k: v for k, v in record.items() if k not in ("make", "remove")}
    written["make_numbers"] = record["make"].refs.tolist()
    written["remove_numbers"] = record["remove"].refs.tolist()
    return written


def _for_older(record):
    """The record with its folders by name where a release from before can read
    it at that size, else by number: it then refuses it."""
    room = _PLAIN_LIMIT - len(json.dumps(_by_number(record)))
    for name in itertools.chain(record["make"], record["remove"]):
        if room < 0:
            break
        room -= len(json.dumps(name)) + 2
    if room < 0:
        return _by_number(record)
    return {**record, "make": list(record["make"]), "remove": list(record["remove"])}


def _headed(record):
    """The record with its state and ID first: the host reads no further."""
    first = {key: record[key] for key in ("state", "id") if key in record}
    return {**first, **record}


def _write_journal(stage_fd, journal):
    """The copy in the checkout, which a release from before the host's own
    journal reads."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink("journal.tmp", dir_fd=stage_fd)
    descriptor = os.open("journal.tmp", _NEW | os.O_NOFOLLOW, 0o600, dir_fd=stage_fd)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(_headed(_for_older(journal)), handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.rename("journal.tmp", "journal", src_dir_fd=stage_fd, dst_dir_fd=stage_fd)
    os.fsync(stage_fd)


@contextlib.contextmanager
def _checkout_journal(git_fd):
    """The journal in the checkout, open, and its size; ``(None, 0)`` where
    there is none."""
    try:
        with _open(_STAGE, git_fd) as stage_fd:
            descriptor = os.open("journal", _READ, dir_fd=stage_fd)
    except FileNotFoundError:
        yield None, 0
        return
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ApplyError("incomplete")
        yield handle, info.st_size


def _glance(git_fd):
    """``(state, ID)`` of the journal in the checkout, or None where there is
    none: all the host asks of it. The workspace writes that file, so the host
    reads how it begins and takes none of the rest apart."""
    with _checkout_journal(git_fd) as (handle, _):
        if handle is None:
            return None
        found = _OPENING.match(handle.read(128))
    if found is None:
        raise ApplyError("incomplete")
    state, identity = found.groups()
    return state.decode(), identity and identity.decode()


def unfinished_staging(git_dir):
    """The staging folder of an apply that ``git_dir`` keeps unfinished, or
    None; for ``purge``, on the host, so only how its journal begins is read.
    One that says it finished is also read whole, up to a size, and judged by the
    record: ``purge`` deletes the originals beside it. An OSError means that it
    cannot be told."""
    staging = os.path.join(git_dir, _STAGE)
    try:
        with _open(git_dir) as git_fd, _checkout_journal(git_fd) as (handle, size):
            if handle is None:
                return None
            opening = handle.read(128)
            found = _OPENING.match(opening)
            if found is None or found.group(1) != b"committed":
                return staging
            if size > _CHECKED_BYTES:
                return staging
            # Once: the workspace can change the file between two reads, and make
            # it longer than it was, so the limit is on what was read.
            data = opening + handle.read(_CHECKED_BYTES + 1 - len(opening))
            if len(data) > _CHECKED_BYTES:
                return staging
            record = _valid_journal(data)
    except FileNotFoundError:
        return None
    except ApplyError:  # a journal that cannot be understood
        return staging
    return None if record["state"] == "committed" else staging


def _read_journal(git_fd):
    """The journal in the checkout taken apart, or None. For the workspace's own
    writer, which follows it: never on the host."""
    with _checkout_journal(git_fd) as (handle, size):
        if handle is None:
            return None
        data = handle.read(min(size, _JOURNAL_LIMIT) + 1)
    return _valid_journal(data)


def _bounded(value, most):
    """``value``, a list of at most ``most``."""
    if type(value) is not list or len(value) > most:
        raise ValueError
    return value


def _valid_journal(data):
    """The record ``data`` holds; ApplyError where it is not one an apply could
    have written. It may be the workspace's, so every count and size in it is
    bounded before anything is done with it."""
    try:  # rollback reads nothing that is not checked here
        if len(data) > _JOURNAL_LIMIT:
            raise ValueError
        journal = json.loads(data)
        ops = _bounded(journal["ops"], MAX_ENTRIES)
        paths = [op["path"] for op in ops]
        if any(map(unsafe_path, paths)):  # first: what follows goes over them
            raise ValueError
        if "make_numbers" in journal:  # a folder above a safe path is safe
            depths = [path.count("/") for path in paths]
            for part in ("make", "remove"):
                refs = _bounded(journal.pop(part + "_numbers"), _MOST_FOLDERS)
                for ref in refs:
                    if type(ref) is not int:
                        raise ValueError
                    number, depth = divmod(ref, _DEPTHS)
                    if not (0 <= number < len(depths) and 0 < depth <= depths[number]):
                        raise ValueError
                journal[part] = _Folders(paths, refs)
        else:
            for part in ("make", "remove"):
                if any(map(unsafe_path, _bounded(journal[part], _MOST_FOLDERS))):
                    raise ValueError
        for op in ops:
            for side in (op["old"], op["new"]):
                if side is not None and not (
                    len(side) == 2 and side[0] in MODES and OBJECT.fullmatch(side[1])
                ):
                    raise ValueError
            if type(op["crlf"]) is not bool:
                raise ValueError
        if (
            journal["state"] not in ("applying", "writing", "committed")
            or type(journal["filemode"]) is not bool
            or not (journal["head"] is None or OBJECT.fullmatch(journal["head"]))
            or "id" in journal
            and (
                len(_bounded(journal["folders"], _MOST_FOLDERS))
                != len(journal["remove"])
                or any(  # a group and a mode, in one number
                    type(kept) is not int or not 0 <= kept < 1 << 44
                    for kept in journal["folders"]
                )
            )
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


def _preserve(git_fd, folder_fd, name, *, exact=True):
    """Move something that must not be deleted to a lasting place."""
    with contextlib.suppress(FileExistsError):
        os.mkdir(_SAVED, 0o700, dir_fd=git_fd)
    kept = secrets.token_hex(8)
    with _open(_SAVED, git_fd) as saved:
        _move(folder_fd, name, saved, kept, exact=exact)
        os.fsync(saved)
    os.fsync(folder_fd)
    os.fsync(git_fd)
    return f"{_SAVED}/{kept}"


def _discard(git_fd, record=None, made=None, *, exact=True):
    """Remove the staging folder, journal last; True once it is durably gone.

    A file set aside there is deleted only where ``record`` shows it is safe: an
    original that Git holds, or a new file of this apply that still holds what
    was approved. Everything else is moved to the saved folder.
    """
    with contextlib.suppress(OSError), _open(_STAGE, git_fd) as stage_fd:
        for part in ("held", "new", "old", "dirs"):
            with contextlib.suppress(FileNotFoundError):
                with _open(part, stage_fd) as folder:
                    most = _MOST_FOLDERS if part == "dirs" else _MOST_STAGED
                    for name in _names(folder, most):
                        if part == "dirs":
                            try:
                                os.rmdir(name, dir_fd=folder)
                            except OSError:  # something was put into it since
                                _preserve(git_fd, folder, name, exact=exact)
                        elif _proven(folder, name, part, record, made or {}):
                            os.unlink(name, dir_fd=folder)
                        else:
                            _preserve(git_fd, folder, name, exact=exact)
                os.rmdir(part, dir_fd=stage_fd)
        # Anything else a killed process left, then the journal.
        names = _names(stage_fd, _MOST_STAGED)
        for name in sorted(names, key=lambda name: name == "journal"):
            if name in ("journal", "journal.tmp") or name.startswith("probe-"):
                os.unlink(name, dir_fd=stage_fd)
            else:
                _preserve(git_fd, stage_fd, name, exact=exact)
        os.rmdir(_STAGE, dir_fd=git_fd)
    with contextlib.suppress(OSError):  # a finished apply must not fail here
        if _lstat(git_fd, _STAGE) is None:
            os.fsync(git_fd)
            return True
    return False


def _proven(folder_fd, name, part, record, made):
    """Whether deleting ``name`` from the staging folder ``part`` loses nothing.
    It starts with the number of its file in ``record``."""
    number = name.partition("-")[0]
    if record is None or not number.isdecimal() or int(number) >= len(record["ops"]):
        return False
    op = record["ops"][int(number)]
    side = op["old" if part == "old" else "new"]
    if side is None:
        return False
    pin = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder_fd)
    try:
        if part == "old":
            return _pinned_matches(
                pin, old=side, filemode=record["filemode"], crlf=op["crlf"]
            )
        # What an older release staged has no record of which file it is.
        if "id" in record or part == "held":
            if made.get(int(number)) != _identity(os.fstat(pin)):
                return False
        return _pinned_matches(
            pin, old=side, filemode=record["filemode"], crlf=False, blob=False
        )
    finally:
        os.close(pin)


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
    cleared: bool = False  # the staging folder is confirmed gone


def _rollback(root_fd, git_fd, journal, made, moved, *, exact=True):
    """Put the originals back. Never replaces or deletes anyone's changes.

    Nothing is deleted here: what has to leave a path is moved aside in one step
    and looked at where it went, and ``_discard`` deletes only what is proven.
    Works from the journal and what is on disk, so it is safe after any
    interruption and safe to repeat. ``made`` are the new files this apply made
    and ``moved`` the originals it moved away, by number; what is set aside is in
    the checkout, so see ``_restore``. An original that still has its committed
    content need not be kept when something else now holds its place.
    """
    undone = _Undone([], [], [], [])
    ops = list(enumerate(journal["ops"]))
    filemode = journal["filemode"]
    legacy = "id" not in journal  # an older release's, which staged under names
    originals = {op["path"] for _, op in ops if op["old"]}
    with _open(_STAGE, git_fd) as stage_fd:
        for part in ("held", "new", "old", "dirs"):  # some may be gone already
            with contextlib.suppress(FileExistsError):
                os.mkdir(part, 0o700, dir_fd=stage_fd)
        with (
            _open("held", stage_fd) as held_fd,
            _open("new", stage_fd) as new_fd,
            _open("old", stage_fd) as old_fd,
            _open("dirs", stage_fd) as dirs_fd,
        ):
            # Left where a rollback was cut short, so perhaps someone else's.
            for name in _names(held_fd, _MOST_STAGED):
                if not _proven(held_fd, name, "held", journal, made):
                    number = name.partition("-")[0]
                    known = number.isdecimal() and int(number) < len(ops)
                    path = journal["ops"][int(number)]["path"] if known else name
                    place = _preserve(git_fd, held_fd, name, exact=exact)
                    undone.saved.append((path, place))
            for number, op in ops:
                if not op["new"]:
                    continue
                staged = _lstat(new_fd, str(number)) if legacy else None
                if staged is not None:
                    made[number] = _identity(staged)
                try:
                    with _parent(root_fd, op["path"]) as (folder, name):
                        info = _lstat(folder, name)
                        if info is None or made.get(number) != _identity(info):
                            continue
                        if not _matches(folder, name, *op["new"], None, filemode):
                            undone.edited.append(op["path"])
                            continue
                        held = f"{number}-{secrets.token_hex(8)}"
                        _move(folder, name, held_fd, held, exact=exact)
                        if _proven(held_fd, held, "held", journal, made):
                            continue
                        # Something else arrived between the look and the move.
                        undone.replaced.append(op["path"])
                        if not _give_back(held_fd, held, folder, name, exact=exact):
                            place = _preserve(git_fd, held_fd, held, exact=exact)
                            undone.saved.append((op["path"], place))
                except FileNotFoundError:
                    pass
                except NotADirectoryError:
                    # Gone only where an original of this apply stands there again.
                    if _in_the_way(root_fd, op["path"]) not in originals:
                        undone.failed.append(op["path"])
                except OSError as error:
                    if error.errno != errno.ENAMETOOLONG:  # then it is not there
                        undone.failed.append(op["path"])
            for index in reversed(range(len(journal["make"]))):
                path = journal["make"][index]
                with contextlib.suppress(OSError), _parent(root_fd, path) as (up, name):
                    info = _lstat(up, name)
                    # Only a folder this apply is recorded to have made; rmdir
                    # takes none that holds anything.
                    if info and (legacy or made.get(-1 - index) == _identity(info)):
                        os.rmdir(name, dir_fd=up)
            if not legacy:
                for index in _by_depth(journal["remove"]):
                    path = journal["remove"][index]
                    group, mode = divmod(journal["folders"][index], 4096)
                    try:
                        _make_again(root_fd, path, mode, group)
                    except OSError:
                        undone.failed.append(path)
            for number in _by_depth(journal["remove"]) if legacy else ():
                if _lstat(dirs_fd, str(number)) is None:
                    continue
                path = journal["remove"][number]
                try:
                    with _parent(root_fd, path) as (above, name):
                        info = _lstat(above, name)
                        if info is None:
                            _move(dirs_fd, str(number), above, name, exact=exact)
                        elif stat.S_ISDIR(info.st_mode):  # made again meanwhile
                            os.rmdir(str(number), dir_fd=dirs_fd)
                        else:
                            undone.failed.append(path)
                except OSError:
                    undone.failed.append(path)
            for number, op in ops:
                path, old = op["path"], op["old"]
                if not old:
                    continue
                backup = _lstat(old_fd, str(number))

                committed = functools.partial(
                    _pinned_matches, old=old, filemode=filemode, crlf=op["crlf"]
                )

                try:
                    with _parent(root_fd, path) as (folder, name):
                        current = _lstat(folder, name)
                        if backup is None:
                            if current is None:  # gone, and nothing to put back
                                undone.failed.append(path)
                        elif current is None:
                            if not _restore(
                                old_fd,
                                str(number),
                                folder,
                                name,
                                committed,
                                moved.get(number),
                            ):
                                undone.failed.append(path)
                        elif os.path.samestat(current, backup):
                            continue  # it is back already
                        elif _matches(
                            old_fd,
                            str(number),
                            *old,
                            "sha1" if len(old[1]) == 40 else "sha256",
                            filemode,
                            crlf=op["crlf"],
                        ):  # Git has it, so it need not come back
                            if path not in undone.edited:
                                undone.replaced.append(path)
                        else:
                            place = _preserve(git_fd, old_fd, str(number), exact=exact)
                            undone.saved.append((path, place))
                except OSError:
                    undone.failed.append(path)
    try:
        _sync(root_fd, git_fd, journal)  # before anything set aside is dropped
    except OSError:
        if not undone.failed:  # which leave the record in any case
            raise
    return undone


def _give_back(held_fd, held, folder, name, *, exact=True):
    """Put what was taken from ``name`` back, without replacing anything."""
    try:
        pin = os.open(held, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held_fd)
        try:
            if not stat.S_ISDIR(os.fstat(pin).st_mode):
                _name(pin, folder, name)
            elif _lstat(folder, name) is None:
                _move(held_fd, held, folder, name, exact=exact)
            else:
                return False
        finally:
            os.close(pin)
    except OSError:
        return False
    return True


def _make_again(root_fd, path, mode, group):
    """Make a removed folder again, empty, where nothing has its name."""
    with _parent(root_fd, path) as (above, name):
        if (info := _lstat(above, name)) is not None:
            if not stat.S_ISDIR(info.st_mode):
                raise NotADirectoryError(errno.ENOTDIR, "not a folder")
            return
        os.mkdir(name, 0o700, dir_fd=above)
        with _open(name, above) as descriptor:
            _set_group(descriptor, group)
            os.fchmod(descriptor, mode)


def _unfinished(git_fd, paths=(), *, exact=True):
    """What to raise where an apply could not be undone: ``stuck`` where that is
    because nothing can be moved without replacing, which its message says."""
    if exact:
        try:
            with _open(_STAGE, git_fd) as stage_fd:
                _probe_exclusive_rename(stage_fd)
        except OSError as error:
            if error.errno in _NO_SUCH_RENAME:
                return ApplyError("stuck", paths)
    return ApplyError("incomplete", paths)


def _undo(root_fd, git_fd, journal, made, moved, *, exact=True):
    """Roll back, then remove the staging unless something could not be restored.
    While ``cleared`` is not set, the caller keeps its record."""
    try:
        undone = _rollback(root_fd, git_fd, journal, made, moved, exact=exact)
    except OSError:
        raise _unfinished(git_fd, exact=exact) from None
    if undone.failed:
        paths = undone.failed + [path for path, _ in undone.saved]
        raise _unfinished(git_fd, sorted(set(paths)), exact=exact)
    undone.cleared = _discard(git_fd, journal, made, exact=exact)
    return undone


def _pinned_matches(pin, *, old, filemode, crlf, blob=True):
    """Whether the file ``pin`` holds open is ``old``: ``(mode, Git blob ID)``,
    or without ``blob`` the SHA-256 of the content, as a new file is recorded."""
    mode, oid = old
    algorithm = ("sha1" if len(oid) == 40 else "sha256") if blob else None
    if stat.S_ISLNK(os.fstat(pin).st_mode):
        found = _link_digest(os.readlink("", dir_fd=pin), algorithm)
    else:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
        if not stat.S_ISREG(os.fstat(pin).st_mode):
            return False
        with os.fdopen(os.open(f"/proc/self/fd/{pin}", flags), "rb") as handle:
            found = _file_digest(handle, algorithm, crlf)
    return (
        found is not None
        and found[1] == oid
        and (found[0] == mode or not filemode and "120000" not in (mode, found[0]))
    )


def _restore(old_fd, backup, folder, name, committed, moved):
    """Put a set-aside file back if it is an original: the very file this apply
    moved away, which a save during the apply may have changed, or one that still
    holds the committed content. It is pinned first, so the file looked at is the
    one that gets the name, and a link fails rather than replace what was made
    meanwhile. False where it is neither: nothing else is ever put back.
    """
    pin = os.open(backup, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=old_fd)
    try:
        if _identity(os.fstat(pin)) != moved and not committed(pin):
            return False
        _name(pin, folder, name)
        return _identity(os.fstat(pin)) == moved or committed(pin)
    finally:
        os.close(pin)


def _vacant(root_fd, path):
    try:
        with _parent(root_fd, path) as (folder, name):
            return _lstat(folder, name) is None
    except OSError:
        return True


def _differing(root_fd, journal):
    """The paths of an undone apply that do not hold what they held before it.

    The originals were set aside inside the checkout, where the workspace can
    remove them, so a rollback alone is not proof.
    """
    originals = {op["path"] for op in journal["ops"] if op["old"]}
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
        except FileNotFoundError:
            same = old is None
        except NotADirectoryError:
            same = old is None and _in_the_way(root_fd, op["path"]) in originals
        except OSError:
            same = False
        if not same:
            yield op["path"]


def _stage(root_fd, git_fd, entries, plan):
    """Set up the staging folder; ``{path: kept attributes}`` of the files to be
    replaced, read before anything moves."""
    os.mkdir(_STAGE, 0o700, dir_fd=git_fd)
    with _open(_STAGE, git_fd) as stage_fd:
        os.mkdir("old", 0o700, dir_fd=stage_fd)
        _require_unnamed_files(stage_fd)
        _require_exclusive_renames(stage_fd)
    _sync_staging(git_fd)
    kept = {}
    for path, (_, mode, _) in sorted(entries.items()):
        before = plan.existing.get(path)
        if mode in (None, "120000") or not (before and stat.S_ISREG(before.st_mode)):
            continue
        kept[path] = _attributes_to_keep(root_fd, path)
    return kept


def _attributes_to_keep(root_fd, path):
    with _parent(root_fd, path) as (folder, name):
        source = os.open(name, _READ, dir_fd=folder)
    try:
        return _kept_attributes(source)
    except ApplyError as error:
        raise ApplyError(error.code, [path]) from None
    finally:
        os.close(source)


def _unnamed(folder, mode):
    """A new file in ``folder`` without a name, which nothing else can reach."""
    flags = os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC
    return os.open(".", flags, mode, dir_fd=folder)


def _name(descriptor, folder, name):
    """Give an unnamed file its name; fails rather than replace anything."""
    os.link(f"/proc/self/fd/{descriptor}", name, dst_dir_fd=folder)


def _require_unnamed_files(stage_fd):
    """Without them a new file would be reachable before it is complete."""
    probe = "probe-" + secrets.token_hex(8)
    try:
        descriptor = _unnamed(stage_fd, 0o600)
        try:
            _name(descriptor, stage_fd, probe)
            os.unlink(probe, dir_fd=stage_fd)
        finally:
            os.close(descriptor)
    except OSError:
        raise ApplyError("filesystem") from None


def _probe_exclusive_rename(stage_fd):
    """OSError unless a rename that cannot replace works here. ``_discard``
    removes what a failed probe leaves."""
    probe = "probe-" + secrets.token_hex(8)
    os.close(os.open(probe, _NEW, 0o600, dir_fd=stage_fd))
    _rename_noreplace(stage_fd, probe, stage_fd, probe + "-moved")
    os.unlink(probe + "-moved", dir_fd=stage_fd)


def _require_exclusive_renames(stage_fd):
    """Without them an original could be moved onto something."""
    try:
        _probe_exclusive_rename(stage_fd)
    except OSError:
        raise ApplyError("filesystem") from None


def _publish(folder, name, mode, data, note, *, kept=None, group=None):
    """Make ``name`` holding exactly ``data``, never replacing anything.

    A file is complete before it has a name, so what appears there is what was
    written here. ``note`` records which file it is before it can be seen.
    ``kept`` are the attributes of the file it replaces, ``group`` the one a new
    file must get.
    """
    if mode == "120000":
        os.symlink(data, name, dir_fd=folder)
        note(_identity(os.stat(name, dir_fd=folder, follow_symlinks=False)))
        return
    executable = mode == "100755"
    descriptor = _unnamed(folder, 0o777 if executable else 0o666)
    try:
        _fill(descriptor, data, executable, kept, group)
        note(_identity(os.fstat(descriptor)))
        _name(descriptor, folder, name)
    finally:
        os.close(descriptor)


def _fill(descriptor, data, executable, kept, group):
    """Write a new file's content and give it its attributes."""
    with os.fdopen(descriptor, "wb", closefd=False) as handle:
        handle.write(data)
    if kept is not None:
        _keep_attributes(kept, descriptor)
        # Keep the user's permissions; change only execution.
        permissions = kept[1] & 0o777
        if executable:
            permissions |= (permissions & 0o444) >> 2
        else:
            permissions &= ~0o111
        os.fchmod(descriptor, permissions)
    elif group is not None and not _set_group(descriptor, group):
        # The shared group cannot be given: grant the other group no more
        # than everyone gets.
        current = stat.S_IMODE(os.fstat(descriptor).st_mode)
        os.fchmod(descriptor, current & ~0o070 | current & (current & 7) << 3)
    os.fsync(descriptor)


def _require_base(git_fd, base, git=None):
    if git is not None:
        found = git.head()
    else:
        try:
            found = gitstate.head(git_fd, len(base))
        except gitstate.GitStateError:
            raise ApplyError("repository") from None
    if found != base:
        raise ApplyError("moved")


def _write(root_fd, git_fd, base, journal, plan, kept, note, made, moved):
    """Move originals aside, fix the folders, then publish the new files."""
    ops = list(enumerate(journal["ops"]))
    algorithm = "sha1" if len(base) == 40 else "sha256"
    with _open(_STAGE, git_fd) as stage_fd, _open("old", stage_fd) as old_fd:

        def nothing_changed():
            changed = [
                op["path"]
                for number, op in ops
                if op["old"]
                and not _matches(
                    old_fd, str(number), *op["old"], algorithm, crlf=op["crlf"]
                )
            ]
            if changed:
                raise ApplyError("dirty", changed)

        def not_written():
            """The paths that do not hold what this apply was to leave there."""
            written = {op["path"] for _, op in ops if op["new"]}
            ordered = sorted(written)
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
                                and _matches(folder, name, *op["new"], None)
                            )
                        else:
                            good = info is None or (
                                stat.S_ISDIR(info.st_mode)  # made for new files
                                and _first_below(ordered, path) is not None
                            )
                except FileNotFoundError:
                    good = not op["new"]
                except NotADirectoryError:
                    # Deleted only where a new file took the folder's place.
                    good = not op["new"] and _in_the_way(root_fd, path) in written
                except OSError:
                    good = False
                if not good:
                    yield path

        for number, op in ops:
            if op["old"]:
                with _parent(root_fd, op["path"]) as (folder, name):
                    if (info := _lstat(folder, name)) is not None:
                        moved[number] = _identity(info)
                    _move(folder, name, old_fd, str(number), exact=True)
        _sync(root_fd, git_fd, journal)  # safely aside before anything is new
        nothing_changed()  # an edit may have landed since the check
        for index in reversed(_by_depth(journal["remove"])):
            path = journal["remove"][index]
            with _parent(root_fd, path) as (above, name):
                try:
                    os.rmdir(name, dir_fd=above)
                except OSError as error:
                    if error.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                        raise
                    raise ApplyError("untracked", [path]) from None
        for index, path in enumerate(journal["make"]):
            with _parent(root_fd, path) as (above, name):
                os.mkdir(name, dir_fd=above)
                made_here = os.stat(name, dir_fd=above, follow_symlinks=False)
                note(-1 - index, _identity(made_here))
        for number, op in ops:
            if not op["new"]:
                continue
            path, mode = op["path"], op["new"][0]
            with _parent(root_fd, path) as (folder, name):
                try:
                    _publish(
                        folder,
                        name,
                        mode,
                        plan.written(path),
                        functools.partial(note, number),
                        kept=kept.get(path),
                        group=plan.groups.get(path),
                    )
                except FileExistsError:
                    raise ApplyError("untracked", [path]) from None
                except ApplyError as error:
                    raise ApplyError(error.code, [path]) from None
        _sync(root_fd, git_fd, journal)  # every folder, before success
        _require_base(git_fd, base)
        nothing_changed()
        if changed := list(not_written()):
            raise ApplyError("kept", changed)


def apply(
    project,
    writeset,
    *,
    journal,
    head=None,
    check_root=None,
    mounts=(),
    crlf=frozenset(),
):
    """Write the verified ``writeset`` into the checkout's working tree.

    ``journal`` is the host's ``Journal``; ``head`` names the result for a later
    ``recover``; ``mounts`` are the paths in the project that the workspace has
    mounted something else at; ``crlf`` are the confirmed ``line_endings``, and
    the apply is refused where the checkout's are now different. Raises
    ApplyError with the checkout as it was,
    except: ``kept`` when files changed while applying were left as they are, and
    ``incomplete`` when ``recover`` is needed.
    """
    base, entries = writeset.base, writeset.entries
    _refuse_blocked(entries)
    with _locked(project, check_root) as (root_fd, git_fd, forbidden):
        ours, copy = journal.read(), _glance(git_fd)
        for state in (ours and ours["state"], copy and copy[0]):
            if state not in (None, "committed"):
                raise ApplyError("interrupted")
        # A finished apply's leftovers; only the host's record shows what they are.
        if not _discard(git_fd, journal.read(), journal.made()):
            raise ApplyError("failed")  # and their record stays
        journal.remove()
        plan, record = _preflight(
            root_fd, git_fd, forbidden, writeset, mounts, crlf, head, True
        )
        record["id"] = secrets.token_hex(16)  # tells this staging folder from others
        record["folders"] = plan.folders
        committed = {**record, "state": "committed"}
        # A journal that could not be read back would block recovery.
        if len(json.dumps(_by_number(committed))) > _JOURNAL_LIMIT:
            raise ApplyError("limit")
        touching, made, moved = False, {}, {}

        def note(number, identity):
            made[number] = identity
            journal.note(number, identity)

        try:
            kept = _stage(root_fd, git_fd, entries, plan)
            journal.write(record)
            with _open(_STAGE, git_fd) as stage_fd:
                # A state an older release does not know, so that it refuses:
                # it could not put back what was done here.
                _write_journal(stage_fd, {**record, "state": "writing"})
            touching = True  # from here the checkout may differ
            _write(root_fd, git_fd, base, record, plan, kept, note, made, moved)
            journal.write(committed)  # the apply is finished from here
        except BaseException as error:
            with _uninterrupted():
                if not touching:
                    if _discard(git_fd, record, made):
                        journal.remove()
                else:  # from memory, whatever happened to the files on disk
                    # A rollback cut short must not be taken for success, so
                    # nothing is undone unless the record says it is unfinished.
                    try:
                        journal.write(record)
                    except OSError:
                        raise ApplyError("incomplete") from None
                    undone = _undo(root_fd, git_fd, record, made, moved)
                    if not undone.cleared:  # its record stays: not finished
                        raise _unfinished(git_fd)
                    journal.remove()
                    _refuse_kept(error, undone)
            if isinstance(error, ApplyError) or not isinstance(error, Exception):
                raise
            raise ApplyError("failed") from None
        # Finished: nothing from here on may undo it.
        with contextlib.suppress(OSError):
            with _open(_STAGE, git_fd) as stage_fd:
                _write_journal(stage_fd, committed)
        # The record stays until the leftovers are confirmed gone.
        if _discard(git_fd, committed, made):
            journal.remove()
    return _applied(entries)


def _applied(entries):
    return {
        "state": "applied",
        "written": sorted(p for p, (_, mode, _) in entries.items() if mode),
        "removed": sorted(p for p, (_, mode, _) in entries.items() if not mode),
    }


def _refuse_blocked(entries):
    blocked = []
    for path, (old, mode, data) in sorted(entries.items()):
        if code := blocked_reason(path, old and old[0], mode, data):
            blocked.append((code, path))
    if blocked:
        code = blocked[0][0]
        raise ApplyError(code, [path for found, path in blocked if found == code])
    if too_many_folders(entries):  # before any of their names is made
        raise ApplyError("limit")


def _refuse_kept(error, undone):
    """Raise ``kept`` where the rollback after ``error`` left someone's changes."""
    kept = undone.edited + [path for path, _ in undone.saved]
    if isinstance(error, ApplyError) and error.code == "kept":
        kept += error.paths
    if kept:
        raise ApplyError("kept", sorted(set(kept))) from None


def _preflight(
    root_fd,
    git_fd,
    forbidden,
    writeset,
    mounts,
    crlf,
    head,
    filemode,
    git=None,
    moved_whole=False,
):
    """``(plan, journal record)`` of an apply. Writes nothing."""
    base, entries = writeset.base, writeset.entries
    _require_base(git_fd, base, git)
    if any(gitstate.exists(git_fd, name) for name in _OPERATIONS):
        raise ApplyError("operation")
    if os.fstat(git_fd).st_dev != os.fstat(root_fd).st_dev:
        raise ApplyError("filesystem")
    if git is not None:
        index = git.index()
    else:
        try:
            index = gitstate.index(git_fd, len(base))
        except gitstate.GitStateError as error:
            raise ApplyError("index" if error.split else "repository") from None
    plan = _plan(
        root_fd,
        git_fd,
        forbidden,
        writeset,
        index,
        frozenset(mounts),
        frozenset(crlf),
        filemode,
        moved_whole=moved_whole,
    )
    record = {
        "state": "applying",
        "head": head,
        "filemode": filemode,  # an older release reads it
        "ops": [
            {
                "path": path,
                "old": old and list(old),
                "crlf": path in plan.crlf,
                "new": [mode, hashlib.sha256(plan.written(path)).hexdigest()]
                if mode
                else None,
            }
            for path, (old, mode, _) in sorted(entries.items())
        ],
        "make": plan.make,
        "remove": plan.remove,
    }
    return plan, record


# ---- the earlier method, run inside the workspace --------------------------------
def lacks_unnamed_files(project):
    """Whether the checkout is on a filesystem that cannot make files without a
    name, which ``apply`` needs. Writes nothing. Any other trouble reads as no:
    ``apply`` then refuses for what it is, and there is no other way for it."""
    try:
        with _open(project) as root_fd:
            os.close(_unnamed(root_fd, 0o600))
    except OSError as error:
        return error.errno in (errno.EOPNOTSUPP, errno.EISDIR)
    return False


def apply_in_workspace(
    project,
    writeset,
    *,
    head=None,
    mounts=(),
    crlf=frozenset(),
    filemode=True,
    git=None,
):
    """Write ``writeset`` from inside the workspace, as releases before the
    host's writer did.

    For the engine only, on a checkout ``lacks_unnamed_files`` says the host
    cannot write, after the user accepted that the workspace then writes it. New
    files are prepared under names in the staging folder and linked from there;
    ``recover`` without a host journal undoes it. ``filemode`` is Git's
    ``core.filemode``. ``git`` has the Git ``folder``, the ``common`` one, and
    ``head()`` and ``index()`` as Git answers them, so that a split index or a
    Git folder elsewhere works as before. Raises as ``apply`` does.
    """
    base, entries = writeset.base, writeset.entries
    _refuse_blocked(entries)
    with _locked(project, git=git) as (root_fd, git_fd, forbidden):
        found = _read_journal(git_fd)
        if found is not None and found["state"] != "committed":
            raise ApplyError("interrupted")
        if not _discard(git_fd, found, {}, exact=False):
            raise ApplyError("failed")
        plan, record = _preflight(
            root_fd,
            git_fd,
            forbidden,
            writeset,
            mounts,
            crlf,
            head,
            filemode,
            git=git,
            moved_whole=True,
        )
        committed = {**record, "state": "committed"}
        if len(json.dumps(_by_number(committed))) > _JOURNAL_LIMIT:
            raise ApplyError("limit")

        def journal(value):
            with _open(_STAGE, git_fd) as stage_fd:
                _write_journal(stage_fd, value)

        touching, moved = False, {}
        try:
            _stage_named(root_fd, git_fd, entries, plan, record["ops"])
            journal(record)
            touching = True  # from here the checkout may differ
            _write_named(root_fd, git_fd, base, record, plan, moved, git)
            journal(committed)
        except BaseException as error:
            with _uninterrupted():
                if not touching:
                    _discard(git_fd, record, {}, exact=False)
                else:
                    # As in ``apply``: undo only what is recorded as unfinished.
                    try:
                        journal(record)
                    except OSError:
                        raise ApplyError("incomplete") from None
                    undone = _undo(root_fd, git_fd, record, {}, moved, exact=False)
                    if not undone.cleared:
                        raise ApplyError("incomplete")
                    _refuse_kept(error, undone)
            if isinstance(error, ApplyError) or not isinstance(error, Exception):
                raise
            raise ApplyError("failed") from None
        _discard(git_fd, committed, {}, exact=False)
    return _applied(entries)


def _stage_named(root_fd, git_fd, entries, plan, ops):
    """Prepare every new file in ``new``, named by its number."""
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
                data = plan.written(path)
                if mode == "120000":
                    os.symlink(data, str(number), dir_fd=new_fd)
                    continue
                before, kept = plan.existing.get(path), None
                if before is not None and stat.S_ISREG(before.st_mode):
                    kept = _attributes_to_keep(root_fd, path)
                executable = mode == "100755"
                descriptor = os.open(
                    str(number), _NEW, 0o777 if executable else 0o666, dir_fd=new_fd
                )
                try:
                    _fill(descriptor, data, executable, kept, plan.groups.get(path))
                except ApplyError as error:
                    raise ApplyError(error.code, [path]) from None
                finally:
                    os.close(descriptor)
            os.fsync(new_fd)
        _require_hard_links(stage_fd)
    _sync_staging(git_fd)


def _require_hard_links(stage_fd):
    """Without them a new file could not be added without risking an overwrite,
    nor an original put back."""
    probe = "probe-" + secrets.token_hex(8)
    linked = probe + "-linked"
    try:
        os.close(os.open(probe, _NEW, 0o600, dir_fd=stage_fd))
        pin = os.open(probe, os.O_PATH | os.O_CLOEXEC, dir_fd=stage_fd)
        try:
            os.link(probe, linked, src_dir_fd=stage_fd, dst_dir_fd=stage_fd)
            os.unlink(linked, dir_fd=stage_fd)
            _name(pin, stage_fd, linked)  # as a rollback does
            os.unlink(linked, dir_fd=stage_fd)
        finally:
            os.close(pin)
        os.unlink(probe, dir_fd=stage_fd)
    except OSError:
        raise ApplyError("filesystem") from None


def _write_named(root_fd, git_fd, base, record, plan, moved, git=None):
    """Move originals and emptied folders aside, then link the new files in."""
    ops = list(enumerate(record["ops"]))
    filemode = record["filemode"]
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
            for number, path in enumerate(record["remove"]):
                if _lstat(dirs_fd, str(number)) is not None:
                    with _open(str(number), dirs_fd) as emptied:
                        if os.listdir(emptied):
                            raise ApplyError("untracked", [path])

        for number, op in ops:
            if op["old"]:
                with _parent(root_fd, op["path"]) as (folder, name):
                    if (info := _lstat(folder, name)) is not None:
                        moved[number] = _identity(info)
                    _move(folder, name, old_fd, str(number), exact=False)
        _sync(root_fd, git_fd, record)
        nothing_changed()  # an edit may have landed since the check
        # Moved rather than removed, so rolling back restores them exactly.
        for number in reversed(_by_depth(record["remove"])):
            path = record["remove"][number]
            with _parent(root_fd, path) as (above, name):
                _move(above, name, dirs_fd, str(number), exact=False)
        nothing_changed()
        for path in record["make"]:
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
        _sync(root_fd, git_fd, record)
        _require_base(git_fd, base, git)
        nothing_changed()


def _named(root_fd, record, error):
    """``error`` naming also every path of ``record`` that does not hold what it
    held before the apply, so that each can be restored by hand."""
    paths = set(error.paths) | set(_differing(root_fd, record))
    return ApplyError(error.code, sorted(paths))


def recover(project, *, journal=None, check_root=None, git=None):
    """Finish an apply that did not: restore the originals, or tidy up.

    Only on explicit request, never as part of another call; calling again is
    safe. With ``journal``, the host's, only that record is followed, and None is
    returned when the checkout holds a journal the workspace must act on first:
    there is no record of the host's, or the staging folder is another apply's.
    Without, the checkout's own is followed: for the engine only, which may say
    with ``git`` where the Git folder is. Raises ApplyError; where the originals
    are not all back, it names every path that does not hold its own.
    """
    exact = journal is not None  # the host's: nothing it moves may replace
    with _locked(project, check_root, git) as (root_fd, git_fd, _):
        staged = _staged(git_fd)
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
        made = journal.made() if journal is not None else {}
        gone = True
        if record is None or record["state"] == "committed":
            result["state"] = "clean" if record is None else "applied"
            gone = _discard(git_fd, record, made, exact=exact)
            if record is None and not gone:
                raise _unfinished(git_fd, exact=exact)
        else:
            with _uninterrupted():
                undone = _Undone([], [], [], [])
                # Without it an older release recovered, or it was removed.
                if staged:
                    try:
                        undone = _undo(root_fd, git_fd, record, made, {}, exact=exact)
                        if not undone.cleared:
                            saved = sorted({path for path, _ in undone.saved})
                            raise _unfinished(git_fd, saved, exact=exact)
                    except ApplyError as error:
                        raise _named(root_fd, record, error) from None
                kept = set(undone.replaced + undone.edited)
                if journal is not None:
                    if missing := [
                        op["path"]
                        for op in record["ops"]
                        if op["old"] and _vacant(root_fd, op["path"])
                    ]:
                        error = ApplyError("incomplete", missing)
                        raise _named(root_fd, record, error)
                    kept.update(_differing(root_fd, record))
                    kept.difference_update(path for path, _ in undone.saved)
                if not staged:  # someone else put it back
                    try:
                        _sync(root_fd, git_fd, record)
                    except OSError:
                        raise ApplyError("incomplete") from None
            result = {
                "state": "restored",
                "head": head,
                "kept": sorted(kept),
                "saved": undone.saved,
            }
        # A finished apply's record stays while its leftovers do.
        if journal is not None and gone:
            journal.remove()
    return result


def _staged(git_fd):
    """Whether there is a staging folder. Only nothing at its name means there is
    none: anything else there was not cleared, and is not looked past."""
    info = _lstat(git_fd, _STAGE)
    if info is None:
        return False
    if not stat.S_ISDIR(info.st_mode):
        raise ApplyError("incomplete")
    return True


def _another_apply(git_fd, record):
    """Whether the staging folder is that of another, unfinished apply, as after
    an older release ran one: this record's numbers would name its files."""
    try:
        found = _glance(git_fd)
    except (ApplyError, OSError):
        return False  # damaged: the host's record stands
    return (
        found is not None and found[0] != "committed" and found[1] != record.get("id")
    )


def _holds_journal(git_fd):
    try:
        with _open(_STAGE, git_fd) as stage_fd:
            return _lstat(stage_fd, "journal") is not None
    except FileNotFoundError:
        return False
