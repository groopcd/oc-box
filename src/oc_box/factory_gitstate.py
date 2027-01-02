"""What a checkout's ``.git`` folder says, read without running Git.

The folder is written from inside the workspace container, and Git runs what its
configuration names, so the host only parses it: through no link, with size
limits, and as hostile bytes. What is read here serves to avoid surprising an
honest user. It never widens what apply writes.
"""

import contextlib
import os
import re
import stat
import struct


_HEAD_LIMIT = 4096
_PACKED_LIMIT = 64 * 1024 * 1024
_TABLE_LIMIT = 64 * 1024 * 1024  # all reftables together
_TABLES = 1000
_INDEX_LIMIT = 512 * 1024 * 1024
# Names share their start there, so a small file could spell out very long ones.
_NAME_LIMIT = 64 * 1024  # far past any path Git can check out
_NAMES_LIMIT = 64 * 1024 * 1024  # all names of one index, or of all reftables
_ENTRIES_LIMIT = 2_000_000  # of the index, or refs: each costs far more than its bytes
_LINKS = 5  # symbolic refs followed
_REFTABLE_HEAD = "refs/heads/.invalid"  # what Git leaves in HEAD for reftable
_REF = re.compile(r"refs(/[^/\x00-\x20~^:?*\[\\\x7f]+)+")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class GitStateError(Exception):
    """The repository cannot be read. ``split`` names a split index."""

    def __init__(self, split=False):
        self.split = split
        super().__init__("split index" if split else "repository")


def read(git_fd, path, limit):
    """The bytes of a regular file below ``git_fd``, or None where there is none."""
    *folders, name = path.split("/")
    descriptor = os.dup(git_fd)
    try:
        for folder in folders:
            child = os.open(folder, _DIR, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        with os.fdopen(os.open(name, _READ, dir_fd=descriptor), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise GitStateError
            data = handle.read(limit + 1)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        raise GitStateError from None
    finally:
        os.close(descriptor)
    if len(data) > limit:
        raise GitStateError
    return data


def _oid(value, length):
    return len(value) == length and re.fullmatch("[a-f0-9]+", value) is not None


def _valid_ref(name):
    return (
        _REF.fullmatch(name) is not None
        and ".." not in name
        and not any(part.startswith(".") for part in name.split("/"))
    )


def head(git_fd, length):
    """The commit ``HEAD`` names as ``length`` hex digits, or None before the
    first commit."""
    try:
        name, tables = "HEAD", None
        for _ in range(_LINKS):
            if tables is None:
                data = read(git_fd, name, _HEAD_LIMIT)
                if data is None:
                    found = _packed(git_fd, name)
                    if found is None:
                        return None
                    value, target = found, None
                else:
                    text = data.decode("ascii").strip()
                    target = text[5:] if text.startswith("ref: ") else None
                    value = None if target else text
                if target == _REFTABLE_HEAD:
                    tables, name = _reftable(git_fd, length), "HEAD"
                    continue
            else:
                if (record := tables.get(name)) is None:
                    return None
                value, target = record
            if target is None:
                if not _oid(value, length):
                    raise GitStateError
                return value
            if not _valid_ref(target):
                raise GitStateError
            name = target
    except (UnicodeError, ValueError, IndexError, struct.error):
        raise GitStateError from None
    raise GitStateError


def _packed(git_fd, name):
    # Searched, not split: a planted file of empty lines must not cost memory.
    data = b"\n" + (read(git_fd, "packed-refs", _PACKED_LIMIT) or b"") + b"\n"
    end = data.find(b" " + name.encode() + b"\n")
    if end < 0:
        return None
    return data[data.rfind(b"\n", 0, end) + 1 : end].decode("ascii")


def _varint(data, at):
    """Git's offset encoding: ``(value, next position)``."""
    byte = data[at]
    value = byte & 0x7F
    for _ in range(9):
        at += 1
        if not byte & 0x80:
            return value, at
        byte = data[at]
        value = ((value + 1) << 7) | (byte & 0x7F)
    raise GitStateError


def _reftable(git_fd, length):
    """``{name: (object, target)}`` of all refs; later tables replace earlier."""
    listed = read(git_fd, "reftable/tables.list", _HEAD_LIMIT * 64)
    if listed is None:
        raise GitStateError
    names = listed.decode("ascii").split()
    if len(names) > _TABLES or not all(
        re.fullmatch(r"[A-Za-z0-9_-]+\.(ref|log)", n) for n in names
    ):
        raise GitStateError
    refs, left, spelled = {}, _TABLE_LIMIT, 0
    for name in names:
        data = read(git_fd, f"reftable/{name}", left)
        if data is None:
            raise GitStateError
        left -= len(data)
        spelled = _table(data, length // 2, refs, spelled)
    return {name: record for name, record in refs.items() if record is not None}


def _table(data, size, refs, spelled):
    if data[:4] != b"REFT" or data[4] not in (1, 2):
        raise GitStateError
    header = 24 if data[4] == 1 else 28
    block_size = int.from_bytes(data[5:8], "big")
    start, at = 0, header
    while at < len(data) and data[at] == ord("r"):
        end = start + int.from_bytes(data[at + 1 : at + 4], "big")
        restarts = int.from_bytes(data[end - 2 : end], "big")
        stop, at, name = end - 2 - 3 * restarts, at + 4, b""
        if not at <= stop < end <= len(data):
            raise GitStateError
        while at < stop:
            shared, at = _varint(data, at)
            suffix, at = _varint(data, at)
            kind, suffix = suffix & 7, suffix >> 3
            if shared > len(name) or at + suffix > stop:
                raise GitStateError
            name = name[:shared] + data[at : at + suffix]
            spelled += len(name)
            if len(name) > _NAME_LIMIT or spelled > _NAMES_LIMIT:
                raise GitStateError
            _, at = _varint(data, at + suffix)  # update index
            value = target = None
            if kind in (1, 2):
                value = data[at : at + size].hex()
                at += size * kind
            elif kind == 3:
                count, at = _varint(data, at)
                target = data[at : at + count].decode("utf-8")
                at += count
            elif kind:
                raise GitStateError
            if at > stop:
                raise GitStateError
            key = name.decode("utf-8", "surrogateescape")
            refs[key] = (value, target) if kind else None
            if len(refs) > _ENTRIES_LIMIT:
                raise GitStateError
        start = start + block_size if block_size else end
        if start < end:
            raise GitStateError
        at = start
    return spelled


def index(git_fd, length):
    """``{path: [[mode, object, stage], ...]}`` of the index, as ``ls-files``
    lists it."""
    data = read(git_fd, "index", _INDEX_LIMIT)
    if data is None:
        return {}
    size = length // 2
    try:
        magic, version, count = struct.unpack_from(">4sII", data)
        if magic != b"DIRC" or version not in (2, 3, 4) or count > _ENTRIES_LIMIT:
            raise GitStateError
        # A split index replaces shared entries with unnamed ones, ahead of the
        # extension that says so. None is kept: a file of zeros is all unnamed.
        found, at, name, unnamed, spelled = {}, 12, b"", False, 0
        for _ in range(count):
            start = at
            mode = struct.unpack_from(">I", data, at + 24)[0]
            oid = data[at + 40 : at + 40 + size].hex()
            at += 40 + size
            flags = struct.unpack_from(">H", data, at)[0]
            at += 4 if flags & 0x4000 and version > 2 else 2
            if version == 4:
                strip, at = _varint(data, at)
                end = data.index(b"\0", at)
                if strip > len(name):
                    raise GitStateError
                name = name[: len(name) - strip] + data[at:end]
                at = end + 1
            else:
                end = data.index(b"\0", at)
                name = data[at:end]
                at = start + ((end - start + 8) & ~7)
            spelled += len(name)
            if len(name) > _NAME_LIMIT or spelled > _NAMES_LIMIT:
                raise GitStateError
            if not name:
                unnamed = True
                continue
            key = name.decode("utf-8", "surrogateescape")
            stages = found.setdefault(key, [])
            if len(stages) == 3:  # Git writes no such index
                raise GitStateError
            stages.append([f"{mode:o}", oid, str((flags >> 12) & 3)])
        while at < len(data) - size:  # extensions
            if data[at : at + 4] == b"link":
                raise GitStateError(split=True)
            at += 8 + struct.unpack_from(">I", data, at + 4)[0]
        if unnamed or at != len(data) - size:
            raise GitStateError
    except (ValueError, IndexError, struct.error):
        raise GitStateError from None
    return found


def exists(git_fd, name):
    with contextlib.suppress(FileNotFoundError):
        os.stat(name, dir_fd=git_fd, follow_symlinks=False)
        return True
    return False
