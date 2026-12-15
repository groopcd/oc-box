"""Bounded archive helper, run on the host or in podman unshare, never container.

No project files are executed. Plain tar bytes go through stdin/stdout only.
Extraction refuses traversal, special files, symlink ancestors, hardlink escapes,
setuid/setgid bits, and declared/expanded size mismatches. Xattrs/ACLs are not
copied; SELinux is relabeled by Podman when a restored project is mounted.
"""

import argparse
import bz2
import hashlib
import io
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
import zlib

IMAGE_ARCHIVE_MAX_BYTES = 32 * 1024**3
IMAGE_DECOMPRESSED_MAX_BYTES = 64 * 1024**3
MAX_IMAGE_ENTRIES = 1024
MAX_IMAGE_JSON_BYTES = 4 * 1024 * 1024
MAX_IMAGE_METADATA_CACHE_BYTES = 16 * 1024 * 1024

_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_OCI_BLOB_RE = re.compile(r"blobs/sha256/([0-9a-f]{64})")
_DOCKER_CONFIG_RE = re.compile(r"([0-9a-f]{64})\.json")
_DOCKER_LAYER_TAR_RE = re.compile(r"([0-9a-f]{64})(?:/layer)?\.tar")
_DOCKER_LAYER_META_RE = re.compile(r"([0-9a-f]{64})/(?:json|VERSION)")
_OCI_MANIFEST_MEDIA = frozenset(
    {
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    }
)
_OCI_CONFIG_MEDIA = frozenset(
    {
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json",
    }
)
_OCI_LAYER_MEDIA = frozenset(
    {
        "application/vnd.oci.image.layer.v1.tar",
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.oci.image.layer.v1.tar+zstd",
        "application/vnd.oci.image.layer.nondistributable.v1.tar",
        "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
        "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
        "application/vnd.docker.image.rootfs.diff.tar",
        "application/vnd.docker.image.rootfs.diff.tar.gzip",
    }
)


class BoundedTarInfo(tarfile.TarInfo):
    MAX_EXTENDED_HEADERS = 8

    def _enter_extended(self, archive):
        depth = getattr(archive, "_oc_box_ext_depth", 0) + 1
        if depth > self.MAX_EXTENDED_HEADERS:
            raise ValueError("Nested archive metadata")
        archive._oc_box_ext_depth = depth

    def _proc_pax(self, archive):
        if self.size > 1024 * 1024:
            raise ValueError("Oversized archive metadata")
        self._enter_extended(archive)
        try:
            return super()._proc_pax(archive)
        finally:
            archive._oc_box_ext_depth -= 1

    def _proc_gnulong(self, archive):
        if self.size > 1024 * 1024:
            raise ValueError("Oversized archive name/link metadata")
        self._enter_extended(archive)
        try:
            return super()._proc_gnulong(archive)
        finally:
            archive._oc_box_ext_depth -= 1

    def _proc_sparse(self, archive):
        raise ValueError("Sparse archive extensions are not accepted")


class ImageTarInfo(BoundedTarInfo):
    """Strict tar header policy for container image archives (no chained PAX/GNU)."""

    MAX_EXTENDED_HEADERS = 1

    def _proc_pax(self, archive):
        if self.type != tarfile.XHDTYPE:
            raise ValueError(
                "Global or non-standard PAX headers are not accepted in image archives"
            )
        return super()._proc_pax(archive)

    def _proc_gnulong(self, archive):
        if self.type != tarfile.GNUTYPE_LONGNAME:
            raise ValueError("GNU longlink headers are not accepted in image archives")
        return super()._proc_gnulong(archive)


def create(root, *, excluded_inode=None):
    root = Path(root).absolute()
    # Refuse even same-filesystem bind mounts nested under the selected root;
    # stat.st_dev alone does not distinguish them. Linux mountinfo paths use
    # octal escaping. No filesystem-name-specific logic is used.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        mount = fields[4]
        for encoded, decoded in (
            ("\\040", " "),
            ("\\011", "\t"),
            ("\\012", "\n"),
            ("\\134", "\\"),
        ):
            mount = mount.replace(encoded, decoded)
        location = Path(mount)
        if location != root and location.is_relative_to(root):
            raise ValueError("Nested mounts are not captured implicitly")
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        root_device = os.fstat(root_fd).st_dev
        with tarfile.open(
            fileobj=sys.stdout.buffer, mode="w|", dereference=False
        ) as archive:
            inodes = {}
            root_metadata = os.fstat(root_fd)
            root_entry = tarfile.TarInfo(".")
            root_entry.type = tarfile.DIRTYPE
            root_entry.mode = stat.S_IMODE(root_metadata.st_mode)
            root_entry.uid, root_entry.gid, root_entry.mtime = (
                root_metadata.st_uid,
                root_metadata.st_gid,
                root_metadata.st_mtime,
            )
            archive.addfile(root_entry)

            def add(directory_fd, prefix):
                for name in sorted(os.listdir(directory_fd)):
                    if "\\" in name:
                        raise ValueError(
                            "Backslash filenames are unsupported by backup format v1"
                        )
                    # Keep ancestor resolution anchored to already-opened real
                    # directories. A concurrent rename/symlink swap cannot make
                    # us follow a project path into host credentials.
                    path = Path(f"/proc/self/fd/{directory_fd}") / name
                    relative = prefix / name
                    metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                    add_entry(directory_fd, name, path, relative, metadata)

            def add_entry(directory_fd, name, path, relative, metadata):
                if (metadata.st_dev, metadata.st_ino) == excluded_inode:
                    raise ValueError(
                        "Selected native credential export moved into archived files"
                    )
                if metadata.st_dev != root_device:
                    raise ValueError("Nested filesystems are not captured implicitly")
                if not (
                    stat.S_ISDIR(metadata.st_mode)
                    or stat.S_ISREG(metadata.st_mode)
                    or stat.S_ISLNK(metadata.st_mode)
                ):
                    raise ValueError(
                        "Special files/sockets are not supported in workspace archives"
                    )
                # Construct metadata from lstat rather than tarfile's pathname
                # lookup so an entry swap cannot change the declared type/size.
                info = tarfile.TarInfo(str(relative))
                info.mode = stat.S_IMODE(metadata.st_mode)
                info.uid, info.gid, info.mtime = (
                    metadata.st_uid,
                    metadata.st_gid,
                    metadata.st_mtime,
                )
                info.size = metadata.st_size if stat.S_ISREG(metadata.st_mode) else 0
                if stat.S_ISDIR(metadata.st_mode):
                    info.type = tarfile.DIRTYPE
                elif stat.S_ISLNK(metadata.st_mode):
                    info.type = tarfile.SYMTYPE
                    info.linkname = os.readlink(name, dir_fd=directory_fd)
                else:
                    identity = (metadata.st_dev, metadata.st_ino)
                    if metadata.st_nlink > 1 and identity in inodes:
                        info.type = tarfile.LNKTYPE
                        info.linkname = inodes[identity]
                        info.size = 0
                    elif metadata.st_nlink > 1:
                        inodes[identity] = str(relative)
                if info.isreg():
                    fd = os.open(
                        path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
                    )
                    with os.fdopen(fd, "rb") as stream:
                        actual = os.fstat(stream.fileno())
                        if not stat.S_ISREG(actual.st_mode) or (
                            actual.st_dev,
                            actual.st_ino,
                            actual.st_size,
                        ) != (metadata.st_dev, metadata.st_ino, metadata.st_size):
                            raise ValueError("File changed while backing up")
                        archive.addfile(info, stream)
                        if (
                            os.fstat(stream.fileno()).st_size,
                            os.fstat(stream.fileno()).st_mtime_ns,
                        ) != (metadata.st_size, metadata.st_mtime_ns):
                            raise ValueError("File changed while backing up")
                else:
                    archive.addfile(info)
                    if info.islnk():
                        current = path.lstat()
                        if (
                            current.st_dev,
                            current.st_ino,
                            current.st_size,
                            current.st_mtime_ns,
                        ) != (
                            metadata.st_dev,
                            metadata.st_ino,
                            metadata.st_size,
                            metadata.st_mtime_ns,
                        ):
                            raise ValueError("File changed while backing up")
                if info.isdir():
                    child = os.open(
                        name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=directory_fd,
                    )
                    try:
                        current = os.fstat(child)
                        if (current.st_dev, current.st_ino) != (
                            metadata.st_dev,
                            metadata.st_ino,
                        ):
                            raise ValueError("Directory changed while backing up")
                        add(child, relative)
                        current = os.fstat(child)
                        if current.st_mtime_ns != metadata.st_mtime_ns:
                            raise ValueError("Directory changed while backing up")
                    finally:
                        os.close(child)

            add(root_fd, PurePosixPath())
            if os.fstat(root_fd).st_mtime_ns != root_metadata.st_mtime_ns:
                raise ValueError("Root directory changed while backing up")
    finally:
        os.close(root_fd)


def _safe_name(name):
    path = PurePosixPath(name)
    if (
        not name
        or path.is_absolute()
        or any(part in ("", ".", "..") for part in name.split("/"))
        or "\0" in name
        or "\\" in name
    ):
        raise ValueError("Unsafe archive path")
    return path


def _member_size(member):
    if member.sparse is not None:
        raise ValueError("Sparse archive extensions are not accepted")
    if not member.isreg() and member.size != 0:
        raise ValueError("Nonregular archive entries cannot carry payload data")
    if member.size < 0:
        raise ValueError("Invalid archive size")
    return member.size


def registry_payload(workspace, project):
    """Create the registry component from reviewed identity fields in memory."""
    data = json.dumps({"id": workspace, "project": project}, sort_keys=True).encode()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        entry = tarfile.TarInfo("workspace.json")
        entry.mode, entry.size = 0o600, len(data)
        archive.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


def verify_registry(stream, limit, record_limit, workspace, project):
    """Check a registry component without writing any archived evidence."""
    seen = set()
    types = {}
    matched = False
    total = 0
    with tarfile.open(fileobj=stream, mode="r|", tarinfo=BoundedTarInfo) as archive:
        for member in archive:
            if member.name == ".":
                if seen or not member.isdir() or member.size != 0:
                    raise ValueError("Invalid root directory archive entry")
                seen.add(".")
                continue
            name = member.name.rstrip("/") if member.isdir() else member.name
            path = _safe_name(name)
            total += _member_size(member)
            if total > limit or name in seen:
                raise ValueError("Registry archive exceeds its bounds")
            for parent in path.parents:
                if types.setdefault(parent, tarfile.DIRTYPE) != tarfile.DIRTYPE:
                    raise ValueError("Archive would traverse a symlink/non-directory")
                if len(types) >= 2_000_000:
                    raise ValueError("Registry archive exceeds its bounds")
            seen.add(name)
            if not member.isdir() and path in types:
                raise ValueError("Archive entry collides with an ancestor directory")
            if member.isreg():
                types[path] = tarfile.REGTYPE
            elif member.islnk():
                if types.get(_safe_name(member.linkname)) != tarfile.REGTYPE:
                    raise ValueError("Hardlink must name a prior regular archive entry")
                types[path] = tarfile.REGTYPE
            elif member.issym():
                if "\0" in member.linkname:
                    raise ValueError("Invalid link target")
                types[path] = tarfile.SYMTYPE
            elif member.isdir():
                types[path] = tarfile.DIRTYPE
            else:
                raise ValueError("Device nodes, sockets, and FIFOs are not restored")
            if name == "workspace.json":
                if not member.isreg() or member.size > record_limit:
                    raise ValueError(
                        "Recovered registry must be a bounded regular file"
                    )
                with archive.extractfile(member) as record:
                    value = json.load(record)
                matched = (
                    type(value) is dict
                    and value.get("id") == workspace
                    and value.get("project") == project
                )
    # Even discarded bytes must pass age's final authentication check.
    while stream.read(1024 * 1024):
        pass
    if not matched:
        raise ValueError("Recovered registry does not match manifest")


def extract(root, limit, owners=False, *, stream=None):
    root = Path(root)
    if root.is_symlink() or not root.is_dir() or any(root.iterdir()):
        raise ValueError("Extraction destination must be an empty real directory")
    seen = set()
    regular = set()
    hardlinks = set()
    directories = []
    total = 0

    def destination(name):
        path = _safe_name(name)
        current = root
        for part in path.parts[:-1]:
            current = current / part
            if current.is_symlink() or (current.exists() and not current.is_dir()):
                raise ValueError("Archive would traverse a symlink/non-directory")
            current.mkdir(mode=0o700, exist_ok=True)
        return root / str(path)

    with tarfile.open(
        fileobj=stream or sys.stdin.buffer, mode="r|", tarinfo=BoundedTarInfo
    ) as archive:
        for member in archive:
            if member.name == ".":
                if seen or not member.isdir() or member.size != 0:
                    raise ValueError("Invalid root directory archive entry")
                seen.add(".")
                directories.append((root, member))
                continue
            name = member.name.rstrip("/") if member.isdir() else member.name
            size = _member_size(member)
            path = destination(name)
            if name in seen or len(seen) >= 2_000_000:
                raise ValueError("Duplicate/excessive archive entries")
            seen.add(name)
            total += size
            if total > limit:
                raise ValueError("Archive expanded beyond its bound")
            if member.isdir():
                if path.is_symlink() or (path.exists() and not path.is_dir()):
                    raise ValueError("Directory collides with existing entry")
                path.mkdir(mode=0o700, exist_ok=True)
                directories.append((path, member))
            elif member.isreg():
                fd = os.open(
                    path,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                )
                source = archive.extractfile(member)
                if source is None:
                    raise ValueError("Missing archive content")
                with os.fdopen(fd, "wb") as output:
                    remaining = member.size
                    while remaining:
                        chunk = source.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise ValueError("Truncated archive file")
                        output.write(chunk)
                        remaining -= len(chunk)
                regular.add(name)
            elif member.issym():
                if "\0" in member.linkname:
                    raise ValueError("Invalid link target")
                os.symlink(member.linkname, path)
            elif member.islnk():
                target = str(_safe_name(member.linkname))
                if target not in regular:
                    raise ValueError("Hardlink must name a prior regular archive entry")
                os.link(root / target, path, follow_symlinks=False)
                regular.add(name)
                hardlinks.add(name)
            else:
                raise ValueError("Device nodes, sockets, and FIFOs are not restored")
            if not member.isdir() and name not in hardlinks:
                apply_metadata(path, member, owners)
    # Consume padding/trailing bytes so age verifies its final auth chunk.
    source = stream or sys.stdin.buffer
    while source.read(1024 * 1024):
        pass
    for path, member in reversed(directories):
        if path == root:
            # Keep staging roots private even when an archived root had mode
            # 0777/0000. Content modes are kept, but other local users must not
            # be able to modify staging before activation or block cleanup.
            os.chmod(root, 0o700)
            os.utime(root, (member.mtime, member.mtime), follow_symlinks=False)
        else:
            apply_metadata(path, member, owners)


def apply_metadata(path, member, owners):
    if owners:
        os.chown(path, member.uid, member.gid, follow_symlinks=False)
    if not member.issym():
        os.chmod(path, member.mode & 0o777)  # never restore setuid/setgid/sticky
        os.utime(path, (member.mtime, member.mtime), follow_symlinks=False)


class _BoundedReader:
    """Count every raw byte read from a non-seekable decrypted stream."""

    def __init__(self, stream, limit):
        self._stream = stream
        self._limit = limit
        self.total = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = 1024 * 1024
        remaining = self._limit - self.total
        if remaining <= 0:
            extra = self._stream.read(1)
            if extra:
                raise ValueError("Image archive exceeds its byte bound")
            return b""
        chunk = self._stream.read(min(size, remaining + 1))
        if not chunk:
            return b""
        self.total += len(chunk)
        if self.total > self._limit:
            raise ValueError("Image archive exceeds its byte bound")
        return chunk


class _LayerDecompressor:
    """Inspect compression magic bytes and strictly bound expanded layer bytes."""

    def __init__(self, budget):
        self._budget = budget
        self._magic = bytearray()
        self.compression = None
        self.expanded = 0
        self._started = False
        self._decomp = None
        self._pending = b""

    def _account(self, count):
        self.expanded += count
        self._budget[0] += count
        if self._budget[0] > self._budget[1]:
            raise ValueError("Image layer decompressed beyond its bound")

    def _new_decompressor(self):
        if self.compression == "gzip":
            return zlib.decompressobj(16 + zlib.MAX_WBITS)
        if self.compression == "bz2":
            return bz2.BZ2Decompressor()
        if self.compression == "xz":
            return lzma.LZMADecompressor()
        if self.compression == "zstd":
            try:
                from compression import zstd
            except ImportError as exc:
                raise ValueError(
                    "Unsupported compressed image layer format (zstd)"
                ) from exc
            return zstd.ZstdDecompressor()
        return None

    def _start(self, prefix):
        self._started = True
        if prefix.startswith(b"\x1f\x8b"):
            self.compression = "gzip"
        elif prefix.startswith(b"BZh"):
            self.compression = "bz2"
        elif prefix.startswith(b"\xfd7zXZ\x00"):
            self.compression = "xz"
        elif prefix.startswith(b"\x28\xb5\x2f\xfd"):
            self.compression = "zstd"
            # Fail closed immediately if stdlib zstd is unavailable.
            self._decomp = self._new_decompressor()
        else:
            self.compression = None
            self._account(len(prefix))
            return
        if self._decomp is None:
            self._decomp = self._new_decompressor()
        self._feed_compressed(prefix)

    def _feed_compressed(self, chunk):
        data = self._pending + chunk
        self._pending = b""
        while data:
            if self._decomp is None:
                if self.compression == "gzip":
                    if len(data) < 2:
                        self._pending = data
                        return
                    if not data.startswith(b"\x1f\x8b"):
                        raise ValueError("Trailing data after compressed image layer")
                elif self.compression == "bz2":
                    if len(data) < 3:
                        self._pending = data
                        return
                    if not data.startswith(b"BZh"):
                        raise ValueError("Trailing data after compressed image layer")
                elif self.compression == "xz":
                    if len(data) < 6:
                        self._pending = data
                        return
                    if not data.startswith(b"\xfd7zXZ\x00"):
                        raise ValueError("Trailing data after compressed image layer")
                elif self.compression == "zstd":
                    if len(data) < 4:
                        self._pending = data
                        return
                    if not data.startswith(b"\x28\xb5\x2f\xfd"):
                        raise ValueError("Trailing data after compressed image layer")
                self._decomp = self._new_decompressor()
            buf = data
            data = b""
            while True:
                remaining = self._budget[1] - self._budget[0]
                step = min(65536, max(1, remaining + 1))
                try:
                    if self.compression == "gzip":
                        out = self._decomp.decompress(buf, step)
                    else:
                        out = self._decomp.decompress(buf, max_length=step)
                except (
                    zlib.error,
                    OSError,
                    EOFError,
                    lzma.LZMAError,
                    ValueError,
                ) as exc:
                    raise ValueError("Invalid compressed image layer") from exc
                self._account(len(out))
                if self._decomp.eof:
                    data = self._decomp.unused_data
                    self._decomp = None
                    break
                if self.compression == "gzip":
                    if self._decomp.unconsumed_tail:
                        buf = self._decomp.unconsumed_tail
                    else:
                        break
                else:
                    buf = b""
                    if self._decomp.needs_input:
                        break

    def feed(self, chunk):
        if not chunk:
            return
        if not self._started:
            self._magic.extend(chunk)
            if len(self._magic) < 6:
                return
            prefix = bytes(self._magic)
            self._magic.clear()
            self._start(prefix)
            return
        if self.compression is None:
            self._account(len(chunk))
            return
        self._feed_compressed(chunk)

    def finish(self):
        if not self._started:
            if not self._magic:
                return
            prefix = bytes(self._magic)
            self._magic.clear()
            self._start(prefix)
        if self.compression is not None and (self._pending or self._decomp is not None):
            raise ValueError("Truncated compressed image layer")


class _InspectingReader:
    """Stream tar member bytes while hashing, bounding expansion, and caching tiny JSON."""

    def __init__(self, stream, expected_size, hasher, decompressor, *, capture_limit=0):
        self._stream = stream
        self._expected_size = expected_size
        self._hasher = hasher
        self._decompressor = decompressor
        self._capture_limit = capture_limit
        self.captured = bytearray() if capture_limit > 0 else None
        self.bytes_read = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = 65536
        remaining = self._expected_size - self.bytes_read
        if remaining <= 0:
            return b""
        chunk = self._stream.read(min(size, remaining))
        if not chunk:
            raise ValueError("Truncated image archive entry")
        self.bytes_read += len(chunk)
        self._hasher.update(chunk)
        self._decompressor.feed(chunk)
        if self.captured is not None:
            if not self.captured:
                stripped = chunk.lstrip()
                if stripped and stripped[:1] != b"{":
                    self.captured = None
            if self.captured is not None:
                if len(self.captured) + len(chunk) <= self._capture_limit:
                    self.captured.extend(chunk)
                else:
                    self.captured = None
        return chunk


def _normalize_image_member(member):
    raw = member.name
    if raw in (".", "./"):
        if not member.isdir() or member.size != 0:
            raise ValueError("Invalid root directory archive entry")
        return "."
    norm = raw[2:] if raw.startswith("./") else raw
    if member.isdir() and norm.endswith("/"):
        norm = norm[:-1]
    _safe_name(norm)
    return norm


def _clean_tar_info(name, *, size=0, is_dir=False, mtime=0):
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
    info.size = 0 if is_dir else size
    info.mode = 0o755 if is_dir else 0o644
    info.mtime = mtime if isinstance(mtime, (int, float)) and mtime >= 0 else 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    return info


_OCI_LAYOUT_KEYS = frozenset({"imageLayoutVersion"})
_OCI_INDEX_KEYS = frozenset({"schemaVersion", "mediaType", "manifests", "annotations"})
_OCI_INDEX_DESCRIPTOR_KEYS = frozenset(
    {"mediaType", "digest", "size", "annotations", "platform"}
)
_OCI_MANIFEST_KEYS = frozenset(
    {"schemaVersion", "mediaType", "config", "layers", "annotations"}
)
_OCI_CONFIG_DESCRIPTOR_KEYS = frozenset({"mediaType", "digest", "size"})
_OCI_LAYER_DESCRIPTOR_KEYS = frozenset({"mediaType", "digest", "size", "annotations"})
_OCI_PLATFORM_KEYS = frozenset(
    {"architecture", "os", "os.version", "os.features", "variant"}
)
_FORBIDDEN_ANNOTATION_KEYS = frozenset(
    {
        "org.opencontainers.image.ref.name",
        "io.containerd.image.name",
        "org.opencontainers.image.name",
    }
)


def _reject_json_constant(token):
    raise ValueError("Invalid JSON constant in image archive")


def _strict_json_object(pairs):
    obj = {}
    seen_folded = set()
    seen_lower = set()
    for key, value in pairs:
        folded = key.casefold()
        lower = key.lower()
        if key in obj or folded in seen_folded or lower in seen_lower:
            raise ValueError("Duplicate or case-colliding JSON key in image archive")
        seen_folded.add(folded)
        seen_lower.add(lower)
        obj[key] = value
    return obj


def _strict_json_loads(raw):
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(
        text,
        object_pairs_hook=_strict_json_object,
        parse_constant=_reject_json_constant,
    )


def _validate_safe_annotations(annotations):
    if not isinstance(annotations, dict):
        raise ValueError("Invalid OCI image annotations")
    for key, value in annotations.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("Invalid OCI image annotation entry")
        folded = key.casefold()
        if (
            folded in _FORBIDDEN_ANNOTATION_KEYS
            or ".ref." in folded
            or folded.endswith(".ref")
            or ".reference." in folded
        ):
            raise ValueError("External OCI image reference annotation is not allowed")


def _parse_sha256_descriptor(
    descriptor, *, allowed_media, allowed_keys, check_annotations=False
):
    if not isinstance(descriptor, dict):
        raise ValueError("Invalid OCI image descriptor")
    if not (set(descriptor) <= allowed_keys):
        raise ValueError("Unexpected key in OCI image descriptor")
    if check_annotations and "annotations" in descriptor:
        _validate_safe_annotations(descriptor["annotations"])
    media = descriptor.get("mediaType")
    digest = descriptor.get("digest")
    size = descriptor.get("size")
    if (
        media not in allowed_media
        or not isinstance(digest, str)
        or not digest.startswith("sha256:")
        or not _HEX64_RE.fullmatch(digest[7:])
        or type(size) is not int
        or size < 0
    ):
        raise ValueError("Unsupported or malformed OCI image descriptor")
    return media, digest[7:], size


def _sanitize_oci_metadata(held, blobs, json_blobs, expected_hex, decompressed_limit):
    try:
        layout = _strict_json_loads(held["oci-layout"])
        index = _strict_json_loads(held["index.json"])
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid OCI image metadata JSON") from exc
    if (
        not isinstance(layout, dict)
        or set(layout) != _OCI_LAYOUT_KEYS
        or layout.get("imageLayoutVersion") != "1.0.0"
    ):
        raise ValueError("Unsupported OCI image layout version")
    if (
        not isinstance(index, dict)
        or not (set(index) <= _OCI_INDEX_KEYS)
        or type(index.get("schemaVersion")) is not int
        or index["schemaVersion"] != 2
        or ("mediaType" in index and not isinstance(index["mediaType"], str))
        or not isinstance(index.get("manifests"), list)
        or len(index["manifests"]) != 1
    ):
        raise ValueError("OCI image archive must contain exactly one image manifest")
    entry = index["manifests"][0]
    manifest_media, manifest_hex, manifest_size = _parse_sha256_descriptor(
        entry,
        allowed_media=_OCI_MANIFEST_MEDIA,
        allowed_keys=_OCI_INDEX_DESCRIPTOR_KEYS,
    )
    if (
        manifest_hex not in blobs
        or blobs[manifest_hex][0] != manifest_size
        or manifest_hex not in json_blobs
    ):
        raise ValueError("OCI image manifest blob missing or size mismatch")
    try:
        img_manifest = _strict_json_loads(json_blobs[manifest_hex])
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid OCI image manifest blob") from exc
    if (
        not isinstance(img_manifest, dict)
        or not (set(img_manifest) <= _OCI_MANIFEST_KEYS)
        or type(img_manifest.get("schemaVersion")) is not int
        or img_manifest["schemaVersion"] != 2
        or (
            "mediaType" in img_manifest
            and img_manifest["mediaType"] not in _OCI_MANIFEST_MEDIA
        )
        or not isinstance(img_manifest.get("layers"), list)
        or len(img_manifest["layers"]) > MAX_IMAGE_ENTRIES
    ):
        raise ValueError("Malformed OCI image manifest")
    if "annotations" in img_manifest:
        _validate_safe_annotations(img_manifest["annotations"])
    _, config_hex, config_size = _parse_sha256_descriptor(
        img_manifest.get("config"),
        allowed_media=_OCI_CONFIG_MEDIA,
        allowed_keys=_OCI_CONFIG_DESCRIPTOR_KEYS,
    )
    if config_hex == manifest_hex:
        raise ValueError("OCI image manifest and config digests must be distinct")
    if config_hex != expected_hex:
        raise ValueError("Image archive config digest does not match backup manifest")
    if (
        config_hex not in blobs
        or blobs[config_hex][0] != config_size
        or config_hex not in json_blobs
    ):
        raise ValueError("OCI image config blob missing or size mismatch")
    try:
        config_doc = _strict_json_loads(json_blobs[config_hex])
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid OCI image config blob") from exc
    if not isinstance(config_doc, dict):
        raise ValueError("Invalid OCI image config object")
    referenced = {manifest_hex, config_hex}
    referenced_expanded = 0
    for layer in img_manifest["layers"]:
        layer_media, layer_hex, layer_size = _parse_sha256_descriptor(
            layer,
            allowed_media=_OCI_LAYER_MEDIA,
            allowed_keys=_OCI_LAYER_DESCRIPTOR_KEYS,
            check_annotations=True,
        )
        if layer_hex in (config_hex, manifest_hex):
            raise ValueError("OCI image layer cannot reference config or manifest blob")
        blob_info = blobs.get(layer_hex)
        if blob_info is None or blob_info[0] != layer_size:
            raise ValueError("OCI image layer blob missing or size mismatch")
        if layer_media.endswith("+zstd") and blob_info[1] != "zstd":
            raise ValueError("Unsupported compressed image layer format (zstd)")
        referenced_expanded += blob_info[2]
        if referenced_expanded > decompressed_limit:
            raise ValueError("Image layer decompressed beyond its bound")
        referenced.add(layer_hex)
    if set(blobs) != referenced:
        raise ValueError("Unexpected unreferenced blobs in OCI image archive")
    # Strip all external tags/references (annotations) so podman load imports untagged.
    sanitized_entry = {
        "mediaType": manifest_media,
        "digest": "sha256:" + manifest_hex,
        "size": manifest_size,
    }
    platform = entry.get("platform")
    if platform is not None:
        if not isinstance(platform, dict) or not (set(platform) <= _OCI_PLATFORM_KEYS):
            raise ValueError("Invalid OCI image platform descriptor")
        if all(isinstance(k, str) and isinstance(v, str) for k, v in platform.items()):
            sanitized_entry["platform"] = dict(platform)
    sanitized_index = {"schemaVersion": 2, "manifests": [sanitized_entry]}
    return (
        ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'),
        (
            "index.json",
            json.dumps(sanitized_index, separators=(",", ":"), sort_keys=True).encode(
                "utf-8"
            ),
        ),
    )


def _sanitize_docker_metadata(
    held, file_digests, json_files, expected_hex, decompressed_limit
):
    try:
        docker_manifest = _strict_json_loads(held["manifest.json"])
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid Docker image manifest JSON") from exc
    if not isinstance(docker_manifest, list) or len(docker_manifest) != 1:
        raise ValueError("Docker image archive must contain exactly one image")
    entry = docker_manifest[0]
    if not isinstance(entry, dict):
        raise ValueError("Invalid Docker image manifest entry")
    config_path = entry.get("Config")
    layers = entry.get("Layers")
    if (
        not isinstance(config_path, str)
        or config_path not in file_digests
        or not isinstance(layers, list)
        or len(layers) > MAX_IMAGE_ENTRIES
        or not all(isinstance(item, str) and item in file_digests for item in layers)
    ):
        raise ValueError("Docker image archive references missing config or layers")
    if config_path in layers:
        raise ValueError("Docker image layer cannot reference config file")
    if file_digests[config_path][0] != expected_hex:
        raise ValueError("Image archive config digest does not match backup manifest")
    if config_path not in json_files:
        raise ValueError("Docker image config JSON missing or oversized")
    try:
        config_doc = _strict_json_loads(json_files[config_path])
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid Docker image config JSON") from exc
    if not isinstance(config_doc, dict):
        raise ValueError("Invalid Docker image config object")
    referenced_expanded = 0
    for item in layers:
        referenced_expanded += file_digests[item][2]
        if referenced_expanded > decompressed_limit:
            raise ValueError("Image layer decompressed beyond its bound")
    allowed = {config_path, *layers}
    layer_dirs = {
        item.split("/", 1)[0]
        for item in layers
        if "/" in item and _HEX64_RE.fullmatch(item.split("/", 1)[0])
    }
    for name in file_digests:
        if name in allowed:
            continue
        match = _DOCKER_LAYER_META_RE.fullmatch(name)
        if not match or match.group(1) not in layer_dirs:
            raise ValueError("Unexpected unreferenced entry in Docker image archive")
    # Strip all external RepoTags so podman load cannot overwrite existing host tags.
    sanitized = [
        {
            "Config": config_path,
            "RepoTags": [],
            "Layers": list(layers),
        }
    ]
    return (
        (
            "manifest.json",
            json.dumps(sanitized, separators=(",", ":"), sort_keys=True).encode(
                "utf-8"
            ),
        ),
    )


def sanitize_image_archive(
    source,
    destination,
    *,
    expected_image_id,
    archive_limit=IMAGE_ARCHIVE_MAX_BYTES,
    decompressed_limit=IMAGE_DECOMPRESSED_MAX_BYTES,
):
    """Validate and untag an OCI/Docker image tar stream without disk staging.

    Metadata manifests (oci-layout/index.json or manifest.json) are held back
    until all entries are verified, compressed layers are decompressed-bounded,
    and trailing input bytes are drained (authenticating upstream age).
    """
    if not isinstance(expected_image_id, str):
        raise ValueError("Invalid expected image ID")
    expected_hex = expected_image_id.removeprefix("sha256:")
    if not _HEX64_RE.fullmatch(expected_hex):
        raise ValueError("Invalid expected image ID")
    if archive_limit < 1 or decompressed_limit < 1:
        raise ValueError("Positive image archive bounds are required")

    bounded = _BoundedReader(source, archive_limit)
    budget = [0, decompressed_limit]
    seen = set()
    held = {}
    blobs = {}
    json_blobs = {}
    json_files = {}
    json_cache_bytes = 0
    file_digests = {}
    docker_only_entries = False
    out_tar = tarfile.open(fileobj=destination, mode="w|")
    try:
        with tarfile.open(fileobj=bounded, mode="r|", tarinfo=ImageTarInfo) as archive:
            for member in archive:
                if member.sparse is not None or any(
                    key.startswith("GNU.sparse") for key in member.pax_headers
                ):
                    raise ValueError("Sparse archive extensions are not accepted")
                if not (member.isreg() or member.isdir()):
                    raise ValueError(
                        "Symlinks, hardlinks, and special files are not allowed in image archives"
                    )
                size = _member_size(member)
                norm = _normalize_image_member(member)
                if norm == ".":
                    if "." in seen:
                        raise ValueError("Duplicate root directory archive entry")
                    seen.add(".")
                    continue
                if norm in seen or len(seen) >= MAX_IMAGE_ENTRIES:
                    raise ValueError("Duplicate or excessive image archive entries")
                seen.add(norm)
                if member.isdir():
                    if norm not in (
                        "blobs",
                        "blobs/sha256",
                    ) and not _HEX64_RE.fullmatch(norm):
                        raise ValueError(
                            "Unexpected directory in container image archive"
                        )
                    if _HEX64_RE.fullmatch(norm):
                        docker_only_entries = True
                    out_tar.addfile(
                        _clean_tar_info(norm, is_dir=True, mtime=member.mtime)
                    )
                    continue
                entry_stream = archive.extractfile(member)
                if entry_stream is None:
                    raise ValueError("Missing image archive entry payload")
                if norm in (
                    "oci-layout",
                    "index.json",
                    "manifest.json",
                    "repositories",
                ):
                    if size > MAX_IMAGE_JSON_BYTES:
                        raise ValueError("Oversized image archive metadata")
                    raw = entry_stream.read(size + 1)
                    if len(raw) != size:
                        raise ValueError("Truncated image archive metadata")
                    budget[0] += size
                    if budget[0] > budget[1]:
                        raise ValueError("Image archive exceeds decompressed bound")
                    if norm != "repositories":
                        held[norm] = raw
                    else:
                        docker_only_entries = True
                    continue
                blob_match = _OCI_BLOB_RE.fullmatch(norm)
                docker_config_match = _DOCKER_CONFIG_RE.fullmatch(norm)
                is_docker_entry = bool(
                    docker_config_match
                    or _DOCKER_LAYER_TAR_RE.fullmatch(norm)
                    or _DOCKER_LAYER_META_RE.fullmatch(norm)
                )
                if not blob_match and not is_docker_entry:
                    raise ValueError("Unexpected entry in container image archive")
                if is_docker_entry:
                    docker_only_entries = True
                hasher = hashlib.sha256()
                decompressor = _LayerDecompressor(budget)
                capture_limit = 0
                if (
                    (blob_match or docker_config_match)
                    and size <= MAX_IMAGE_JSON_BYTES
                    and json_cache_bytes + size <= MAX_IMAGE_METADATA_CACHE_BYTES
                ):
                    capture_limit = size
                reader = _InspectingReader(
                    entry_stream,
                    size,
                    hasher,
                    decompressor,
                    capture_limit=capture_limit,
                )
                out_tar.addfile(
                    _clean_tar_info(norm, size=size, is_dir=False, mtime=member.mtime),
                    reader,
                )
                if reader.bytes_read != size:
                    raise ValueError("Truncated image archive entry")
                decompressor.finish()
                actual_hex = hasher.hexdigest()
                if blob_match:
                    if actual_hex != blob_match.group(1):
                        raise ValueError("Image blob digest mismatch")
                    blobs[actual_hex] = (
                        size,
                        decompressor.compression,
                        decompressor.expanded,
                    )
                    if reader.captured is not None and len(reader.captured) == size:
                        captured_bytes = bytes(reader.captured)
                        json_blobs[actual_hex] = captured_bytes
                        json_files[norm] = captured_bytes
                        json_cache_bytes += size
                elif (
                    docker_config_match
                    and reader.captured is not None
                    and len(reader.captured) == size
                ):
                    json_files[norm] = bytes(reader.captured)
                    json_cache_bytes += size
                file_digests[norm] = (actual_hex, size, decompressor.expanded)
        # Drain trailing bytes through the bounded reader so upstream age
        # completes its final AEAD authentication check before we emit metadata.
        while bounded.read(1024 * 1024):
            pass
        has_oci = "oci-layout" in held or "index.json" in held
        has_docker = "manifest.json" in held
        if has_oci and not has_docker and not docker_only_entries:
            if not {"oci-layout", "index.json"} <= set(held):
                raise ValueError("Incomplete OCI image archive metadata")
            final_entries = _sanitize_oci_metadata(
                held, blobs, json_blobs, expected_hex, decompressed_limit
            )
        elif has_docker and not has_oci:
            final_entries = _sanitize_docker_metadata(
                held, file_digests, json_files, expected_hex, decompressed_limit
            )
        else:
            raise ValueError("Unsupported or malformed container image archive format")
        for meta_name, meta_bytes in final_entries:
            out_tar.addfile(
                _clean_tar_info(meta_name, size=len(meta_bytes), is_dir=False),
                io.BytesIO(meta_bytes),
            )
    except BaseException:
        # Deliberately do not write tar EOF blocks or metadata on failure.
        raise
    else:
        out_tar.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    create_parser = actions.add_parser("create")
    create_parser.add_argument("root", type=Path)
    create_parser.add_argument("--exclude-inode", type=int, nargs=2)
    extract_parser = actions.add_parser("extract")
    extract_parser.add_argument("root", type=Path)
    extract_parser.add_argument("--limit", type=int, required=True)
    extract_parser.add_argument("--owners", action="store_true")
    verify_parser = actions.add_parser("verify-registry")
    verify_parser.add_argument("workspace")
    verify_parser.add_argument("project")
    verify_parser.add_argument("--limit", type=int, required=True)
    verify_parser.add_argument("--record-limit", type=int, required=True)
    sanitize_parser = actions.add_parser("sanitize-image")
    sanitize_parser.add_argument("--image-id", required=True)
    sanitize_parser.add_argument("--limit", type=int, required=True)
    sanitize_parser.add_argument("--decompressed-limit", type=int, required=True)
    args = parser.parse_args()
    if args.action == "create":
        create(
            args.root,
            excluded_inode=tuple(args.exclude_inode) if args.exclude_inode else None,
        )
    elif args.action == "extract":
        if args.limit < 1:
            raise ValueError("A positive extraction bound is required")
        extract(args.root, args.limit, args.owners)
    elif args.action == "verify-registry":
        if args.limit < 1 or args.record_limit < 1:
            raise ValueError("Positive registry verification bounds are required")
        verify_registry(
            sys.stdin.buffer,
            args.limit,
            args.record_limit,
            args.workspace,
            args.project,
        )
    else:
        if args.limit < 1 or args.decompressed_limit < 1:
            raise ValueError("Positive image archive bounds are required")
        sanitize_image_archive(
            sys.stdin.buffer,
            sys.stdout.buffer,
            expected_image_id=args.image_id,
            archive_limit=args.limit,
            decompressed_limit=args.decompressed_limit,
        )
