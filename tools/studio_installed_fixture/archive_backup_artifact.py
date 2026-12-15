"""Read-only authentication of one fresh synthetic portable workspace archive."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
from hashlib import sha256
from io import BytesIO
from itertools import islice
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
from time import monotonic

from oc_box import backup_archive, backup_crypto, backups, oc_box as box
from oc_box import web_studio_guest_prepared_profile as prepared

from . import archive_stopped_history


_COMPONENTS = ("home.age", "key.age", "manifest.age", "project.age", "registry.age")
_AGE_PREFIX = b"age-encryption.org/v1\n"
_MAX_ARCHIVE = 32 * 1024**2
_MAX_SMALL = 128 * 1024
_SQLITE_PARENT = ".local/share/opencode/"
_FIXTURE_PROJECT = {"fixture.txt": sha256(b"Synthetic Studio workspace\n").digest()}


class BackupArtifactUnverified(ValueError):
    def __init__(self):
        super().__init__("installed-workspace-backup-artifact-unverified")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _VerifiedPortable:
    path: Path
    stamp: tuple
    digest: bytes
    manifest: dict
    sqlite: tuple
    history: bytes | None = None


def _require(ok):
    if not ok:
        raise BackupArtifactUnverified()


def _identity(info):
    return info.st_dev, info.st_ino


def _private_directory(info):
    return (
        stat.S_ISDIR(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o700
        and info.st_uid == os.getuid()
    )


class _Destination:
    def __init__(self, output, fd):
        self.path, self._fd = output, fd
        self._parent = _identity(os.fstat(fd))

    def _current(self):
        selected = self.path.parent.lstat()
        _require(
            _private_directory(selected)
            and _identity(selected) == _identity(os.fstat(self._fd)) == self._parent
        )

    def require_absent(self):
        self._current()
        _require(not self._entries())

    def _entries(self):
        # Open from the pinned directory with a fresh enumeration offset.
        fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=self._fd)
        try:
            with os.scandir(fd) as entries:
                return [row.name for row in islice(entries, 2)]
        finally:
            os.close(fd)

    @contextmanager
    def open_published(self):
        self._current()
        _require(self._entries() == [self.path.name])
        fd = os.open(
            self.path.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=self._fd,
        )
        with os.fdopen(fd, "rb") as archive:
            info = os.fstat(fd)
            stamp = backup_crypto._file_stamp(info)
            _require(
                stat.S_ISREG(info.st_mode)
                and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_uid == os.getuid()
                and info.st_nlink == 1
                and 0 < info.st_size <= _MAX_ARCHIVE
            )
            yield archive, info.st_size
            self._current()
            current = self.path.lstat()
            _require(
                stamp
                == backup_crypto._file_stamp(os.fstat(fd))
                == backup_crypto._file_stamp(current)
                and current.st_nlink == 1
                and self._entries() == [self.path.name]
            )


def destination(batch):
    """Reserve one fresh output directory, leaving any result for later cleanup."""
    return _new_destination(batch, "workspace-backup", "portable.ocbox")


@contextmanager
def _new_destination(batch, parent_name, archive_name):
    try:
        _require(batch.is_absolute() and batch.resolve(strict=True) == batch)
        _require(_private_directory(batch.stat()))
        parent = batch / parent_name
        parent.mkdir(mode=0o700)
        with backup_crypto.reviewed_directory(parent) as fd:
            output = _Destination(parent / archive_name, fd)
            output.require_absent()
            yield output
    except (OSError, backup_crypto.BackupError):
        raise BackupArtifactUnverified() from None


def reopened(verified):
    """Reopen only the reviewed directory, with the same fixed publication name."""
    return backup_crypto.reviewed_directory(verified.path.parent, verified.stamp[0])


def cipher_digest(source, deadline):
    source.seek(0)
    digest = sha256()
    while block := source.read(256 * 1024):
        _require(monotonic() < deadline)
        digest.update(block)
    return digest.digest()


def recheck(verified, *, deadline):
    with reopened(verified) as fd:
        output = _Destination(verified.path, fd)
        with output.open_published() as (stream, _):
            _require(
                backup_crypto._file_stamp(os.fstat(stream.fileno()))
                == verified.stamp[1]
                and cipher_digest(stream, deadline) == verified.digest
            )


def _components(
    source, size, deadline, *, names=_COMPONENTS, limits=None, strict_padding=False
):
    parts = {}
    offset = 0
    with tarfile.open(
        fileobj=source, mode="r|", tarinfo=backup_archive.BoundedTarInfo
    ) as archive:
        for member in archive:
            _require(
                monotonic() < deadline
                and len(parts) < len(names)
                and member.name == names[len(parts)]
                and member.type == tarfile.REGTYPE
                and not member.pax_headers
                and member.offset == offset
                and member.offset_data == offset + tarfile.BLOCKSIZE
                and len(_AGE_PREFIX)
                < member.size
                <= (
                    limits[member.name]
                    if limits is not None
                    else (_MAX_ARCHIVE if member.name == "home.age" else _MAX_SMALL)
                )
            )
            if strict_padding:
                header = os.pread(source.fileno(), tarfile.BLOCKSIZE, offset)
                padding = (-member.size) % tarfile.BLOCKSIZE
                _require(
                    member.mode == 0o600
                    and member.uid == member.gid == 0
                    and not member.linkname
                    and header[257:263] == b"ustar\0"
                    and os.pread(
                        source.fileno(), padding, member.offset_data + member.size
                    )
                    == bytes(padding)
                )
            blocks = (member.size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE
            offset = member.offset_data + blocks * tarfile.BLOCKSIZE
            _require(offset <= size)
            with archive.extractfile(member) as stream:
                value = stream.read(member.size + 1)
            _require(len(value) == member.size and value.startswith(_AGE_PREFIX))
            parts[member.name] = value
    # Production pack() emits a canonical two-block EOF, padded to one tar record.
    minimum = offset + 2 * tarfile.BLOCKSIZE
    rounded = (
        (minimum + tarfile.RECORDSIZE - 1) // tarfile.RECORDSIZE * tarfile.RECORDSIZE
    )
    _require(
        tuple(parts) == names
        and size == rounded
        and os.pread(source.fileno(), size - offset, offset) == bytes(size - offset)
    )
    return parts


def _decrypt(age, identity, ciphertext, deadline):
    identity.seek(0)
    remaining = deadline - monotonic()
    _require(remaining > 0)
    with backup_crypto.memory_file() as plain:
        run = subprocess.run(
            [age, "--decrypt", "--identity", f"/proc/self/fd/{identity.fileno()}"],
            input=ciphertext,
            stdout=plain,
            stderr=subprocess.DEVNULL,
            pass_fds=(identity.fileno(),),
            timeout=min(15, remaining),
            env=backup_crypto.environment(),
        )
        size = os.fstat(plain.fileno()).st_size
        _require(
            run.returncode == 0
            and 0 < size <= len(ciphertext)
            and monotonic() < deadline
        )
        plain.seek(0)
        return plain.read(size)


def _unwrap(age, ciphertext, passphrase, deadline):
    # Use the pinned implementation's separate echo-disabled native age PTY.
    _require(deadline - monotonic() > 40)
    with backup_crypto.memory_file(ciphertext) as wrapped:
        private = backup_crypto._passphrase_tool(
            [age, "--decrypt"], passphrase.decode("ascii"), source=wrapped
        )
    lines = [
        line.strip()
        for line in private.splitlines()
        if line.strip() and not line.startswith(b"#")
    ]
    _require(
        len(lines) == 1 and re.fullmatch(rb"AGE-SECRET-KEY-1[0-9A-Z]{58}", lines[0])
    )
    return private


def _matched_files(plain, wanted, deadline):
    """Compare selected member bytes and absence, with no extraction to disk."""
    known, names = {}, set()
    with tarfile.open(
        fileobj=BytesIO(plain), mode="r|", tarinfo=backup_archive.BoundedTarInfo
    ) as tar:
        for count, member in enumerate(tar, 1):
            _require(
                count <= 4096
                and monotonic() < deadline
                and member.name not in names
                and backup_archive._member_size(member) <= len(plain)
            )
            names.add(member.name)
            if member.name == ".":
                _require(member.isdir())
            else:
                backup_archive._safe_name(member.name)
            if member.name not in wanted:
                continue
            _require(member.isfile())
            with tar.extractfile(member) as stream:
                known[member.name] = sha256(stream.read()).digest()
    _require(
        known == {name: digest for name, digest in wanted.items() if digest is not None}
    )


def verify(output, *, age, passphrase, data, sqlite, deadline):
    """Authenticate every exact ciphertext and bind native DB bytes to the stopped home."""
    try:
        with output.open_published() as (source, size):
            parts = _components(source, size, deadline)
            private = _unwrap(age, parts.pop("key.age"), passphrase, deadline)
            with backup_crypto.memory_file(private) as identity:
                manifest = json.loads(
                    _decrypt(age, identity, parts.pop("manifest.age"), deadline)
                )
                backups.validate_manifest(box, manifest)
                _require(
                    manifest["format"] == "oc-box-backup"
                    and type(manifest["format_version"]) is int
                    and manifest["format_version"] == 1
                    and manifest["kind"] == "portable"
                    and manifest["image_id"] is None
                    and manifest["source_workspace_id"] == data["id"]
                    and manifest["project"] == data["project"]
                    and manifest["container_project"] == box.container_project(data)
                    and manifest["configuration"] == backups.safe_config(data)
                    and manifest["sessions"]
                    == {"host_hints": backups._HOST_HINTS_UNAVAILABLE}
                    and manifest["components"]
                    == {
                        name: {"sha256": sha256(value).hexdigest(), "bytes": len(value)}
                        for name, value in parts.items()
                    }
                )
                registry = _decrypt(age, identity, parts["registry.age"], deadline)
                _require(
                    registry
                    == backup_archive.registry_payload(data["id"], data["project"])
                )
                project = _decrypt(age, identity, parts["project.age"], deadline)
                _matched_files(project, _FIXTURE_PROJECT, deadline)
                home = _decrypt(age, identity, parts["home.age"], deadline)
                _matched_files(
                    home,
                    {
                        _SQLITE_PARENT + name: digest
                        for name, digest in zip(prepared._SQLITE, sqlite, strict=True)
                    },
                    deadline,
                )
            result = _VerifiedPortable(
                output.path,
                (output._parent, backup_crypto._file_stamp(os.fstat(source.fileno()))),
                cipher_digest(source, deadline),
                manifest,
                sqlite,
            )
        return result
    except Exception:
        raise BackupArtifactUnverified() from None


def verify_stopped_archive(original, output, *, age, passphrase, deadline):
    """Use the prepared-profile descriptor checks on the original stopped resources."""
    try:
        original.require_stopped(deadline=deadline)
        path, data = box.find_workspace(workspace_id=original.workspace_id)
        project, home = original.staged._paths
        _require(
            path == original.path
            and data["id"] == original.workspace_id
            and data["project"] == project
        )
        with prepared.pin(
            project, home, deadline=min(deadline, monotonic() + 10)
        ) as pins:
            snapshot = prepared._snapshot_sqlite(pins, min(deadline, monotonic() + 10))
            history = archive_stopped_history.observe(
                pins, min(deadline, monotonic() + 8)
            )
            result = verify(
                output,
                age=age,
                passphrase=passphrase,
                data=data,
                sqlite=snapshot.digests,
                deadline=deadline,
            )
            _require(
                prepared._snapshot_sqlite(pins, min(deadline, monotonic() + 10)).digests
                == snapshot.digests
            )
        original.require_stopped(deadline=deadline)
        return replace(result, history=history)
    except Exception:
        raise BackupArtifactUnverified() from None
