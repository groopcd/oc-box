"""Verify Factory's pinned Git snapshot and build an in-memory test archive."""

import hashlib
import io
import json
import re
import tarfile

if __package__:
    from . import factory_edit
else:
    import factory_edit


_ARCHIVE_LIMIT = 8 * 1024 * 1024
_FILE_COUNT = 1024
_ENTRY_COUNT = 2 * _FILE_COUNT
_PATH_LIMIT = 255
_LISTING_LIMIT = _ENTRY_COUNT * (_PATH_LIMIT + 80)
_COMMIT_LIMIT = 64 * 1024
_OBJECTS_LIMIT = _ARCHIVE_LIMIT + _COMMIT_LIMIT + 96 * (_FILE_COUNT + 1)
_BUNDLE_LIMIT = 65 + 4 + _LISTING_LIMIT + _OBJECTS_LIMIT
_FILE_PROOF_LIMIT = 8 * 1024 * 1024
_DIRECTORY_LIMIT = 2 * 1024 * 1024
_MODE_KIND = {b"100644": b"blob", b"100755": b"blob", b"040000": b"tree"}
_OID = re.compile(rb"[a-f0-9]{40}|[a-f0-9]{64}")
_COMPONENT = re.compile(r"[A-Za-z0-9_.-]+")
_ERRORS = {
    "tree": "Factory could not verify the pinned committed test tree.",
    "candidate": "Factory could not verify the exact candidate for testing.",
    "size": "The Factory test archive exceeds the size limit.",
}


class TestInputError(ValueError):
    def __init__(self, category: str):
        self.category = category
        super().__init__(_ERRORS[category])


def _git_oid(kind, body, width):
    # Match the repository's existing object identity, including its type and size.
    digest = hashlib.sha1(usedforsecurity=False) if width == 40 else hashlib.sha256()
    digest.update(kind + b" " + str(len(body)).encode("ascii") + b"\0")
    digest.update(body)
    return digest.hexdigest().encode("ascii")


def _object_at(bundle, offset, kind, oid, maximum):
    # cat-file --batch writes '<oid> <type> <size>\n<bytes>\n'. A newline
    # inside an object is data, never a delimiter for the next header.
    newline = bundle.find(b"\n", offset, offset + 96)
    prefix = oid + b" " + kind + b" "
    header = bundle[offset:newline] if newline != -1 else b""
    size = header[len(prefix) :]
    if not header.startswith(prefix) or not re.fullmatch(rb"0|[1-9][0-9]{0,7}", size):
        raise TestInputError("tree")
    size = int(size)
    end = newline + 1 + size
    if size > maximum or bundle[end : end + 1] != b"\n":
        raise TestInputError("tree")
    body = bundle[newline + 1 : end]
    if _git_oid(kind, body, len(oid)) != oid:
        raise TestInputError("tree")
    return body, end + 1


def _commit_root(bundle, offset, base):
    commit, offset = _object_at(bundle, offset, b"commit", base, _COMMIT_LIMIT)
    header = commit.partition(b"\n")[0]
    root = header[5:]
    if (
        not header.startswith(b"tree ")
        or len(root) != len(base)
        or not _OID.fullmatch(root)
    ):
        raise TestInputError("tree")
    return root, offset


def _child_oid(tree, name, modes, width):
    # Read the raw mode: ls-tree can normalize a noncanonical mode to 100644.
    offset = 0
    found = None
    oid_size = width // 2
    while offset < len(tree):
        end = tree.find(b"\0", offset)
        if end == -1 or end + 1 + oid_size > len(tree):
            raise TestInputError("tree")
        mode, _, entry_name = tree[offset:end].partition(b" ")
        offset = end + 1 + oid_size
        if entry_name == name:
            if found is not None or mode not in modes:
                raise TestInputError("tree")
            found = tree[end + 1 : offset].hex().encode("ascii")
    if found is None:
        raise TestInputError("tree")
    return found


def read_source(base: str, path: str, bundle: bytes) -> bytes:
    """Verify a commit-to-blob chain before returning source to the caller."""
    if (
        type(bundle) is not bytes
        or len(bundle) > _FILE_PROOF_LIMIT
        or not factory_edit.valid_path(path)
    ):
        raise TestInputError("tree")
    raw_base = base.encode("ascii")
    if not _OID.fullmatch(raw_base):
        raise TestInputError("tree")
    oid, offset = _commit_root(bundle, 0, raw_base)
    *directories, filename = path.encode("ascii").split(b"/")
    for name in directories:
        tree, offset = _object_at(bundle, offset, b"tree", oid, _DIRECTORY_LIMIT)
        oid = _child_oid(tree, name, (b"40000",), len(raw_base))
    tree, offset = _object_at(bundle, offset, b"tree", oid, _DIRECTORY_LIMIT)
    oid = _child_oid(tree, filename, (b"100644", b"100755"), len(raw_base))
    source, offset = _object_at(
        bundle, offset, b"blob", oid, factory_edit._SOURCE_LIMIT
    )
    if offset != len(bundle) or b"\0" in source or b"\r" in source:
        raise TestInputError("tree")
    return source


def _manifest(listing, root):
    records = listing.split(b"\0", _ENTRY_COUNT + 1)
    if records[-1] or len(records) > _ENTRY_COUNT + 1:
        raise TestInputError("tree")
    directories = {"": (root, [])}
    files = {}
    for record in records[:-1]:
        metadata, separator, raw_path = record.partition(b"\t")
        fields = metadata.split(b" ")
        if not separator or len(fields) != 3 or len(raw_path) > _PATH_LIMIT:
            raise TestInputError("tree")
        mode, kind, oid = fields
        if (
            _MODE_KIND.get(mode) != kind
            or len(oid) != len(root)
            or not _OID.fullmatch(oid)
        ):
            raise TestInputError("tree")
        try:
            path = raw_path.decode("ascii")
        except UnicodeError:
            raise TestInputError("tree") from None
        if path.lower().endswith((".pyc", ".pyo")) or any(
            not _COMPONENT.fullmatch(component)
            or component.lower() in (".", "..", ".git", "__pycache__")
            for component in path.split("/")
        ):
            raise TestInputError("tree")
        parent, _, name = path.rpartition("/")
        if parent not in directories or path in directories or path in files:
            raise TestInputError("tree")

        # Reconstruct the raw Git trees. ls-tree prints normalized modes;
        # the authenticated tree identities also reject mode normalization,
        # omitted entries, and any fabricated addition to the manifest.
        raw_entry = mode.lstrip(b"0") + b" " + name.encode("ascii") + b"\0"
        raw_entry += bytes.fromhex(oid.decode("ascii"))
        if kind == b"tree":
            directories[path] = (oid, [])
            name += "/"  # Git compares directory names with a trailing slash.
        else:
            if len(files) == _FILE_COUNT:
                raise TestInputError("tree")
            try:
                tarfile.TarInfo(path).tobuf(tarfile.USTAR_FORMAT, encoding="ascii")
            except ValueError:
                raise TestInputError("tree") from None
            files[path] = (int(mode[-3:], 8), oid)
        directories[parent][1].append((name, raw_entry))

    for path, (oid, entries) in directories.items():
        # A regular-file-only archive cannot preserve an empty subtree.
        if path and not entries:
            raise TestInputError("tree")
        raw_tree = b"".join(entry for _, entry in sorted(entries))
        if _git_oid(b"tree", raw_tree, len(root)) != oid:
            raise TestInputError("tree")
    return files


def _check_archive_size(files):
    block, record = tarfile.BLOCKSIZE, tarfile.RECORDSIZE
    blocks = 2  # USTAR end-of-archive blocks, followed by record padding.
    for _, data in files.values():
        blocks += 1 + (len(data) + block - 1) // block
    if ((blocks * block + record - 1) // record) * record > _ARCHIVE_LIMIT:
        raise TestInputError("size")


def _read_bundle(base, bundle):
    if (
        type(base) is not str
        or type(bundle) is not bytes
        or len(bundle) > _BUNDLE_LIMIT
    ):
        raise TestInputError("tree")
    # The worker sends the base, a four-byte listing length, the NUL-framed
    # ls-tree manifest, then a cat-file response for the commit and each file.
    delimiter = bundle.find(b"\0", 0, 65)
    if delimiter == -1:
        raise TestInputError("tree")
    raw_base = bundle[:delimiter]
    if not _OID.fullmatch(raw_base) or raw_base.decode("ascii") != base:
        raise TestInputError("tree")
    start = delimiter + 1
    listing_size = int.from_bytes(bundle[start : start + 4], "big")
    start += 4
    offset = start + listing_size
    if listing_size > _LISTING_LIMIT or not 0 < len(bundle) - offset <= _OBJECTS_LIMIT:
        raise TestInputError("tree")

    root, object_offset = _commit_root(bundle, offset, raw_base)
    files = {}
    for path, (mode, oid) in _manifest(bundle[start:offset], root).items():
        data, object_offset = _object_at(
            bundle, object_offset, b"blob", oid, _ARCHIVE_LIMIT
        )
        # Literal object reads preserve files and bytes regardless of export
        # attributes. This snapshot represents the tree, not a Git archive.
        files[path] = (mode, data)
    if object_offset != len(bundle):
        raise TestInputError("tree")
    _check_archive_size(files)
    return files


def build_archive(candidate: factory_edit.Candidate, bundle: bytes) -> bytes:
    """Return a deterministic regular-file USTAR archive of the verified candidate."""
    if (
        type(candidate) is not factory_edit.Candidate
        or not factory_edit.valid_path(candidate.path)
        or type(candidate.patch) is not str
        or type(candidate.digest) is not str
        or type(candidate.replacement) is not str
        or len(candidate.replacement) > factory_edit._SOURCE_LIMIT
    ):
        raise TestInputError("candidate")
    files = _read_bundle(candidate.base, bundle)
    original = files.get(candidate.path)
    if original is None:
        raise TestInputError("candidate")
    mode, source = original
    try:
        verified = factory_edit.build_candidate(
            candidate.base,
            candidate.path,
            source,
            json.dumps({"replacement": candidate.replacement}, ensure_ascii=False),
        )
    except factory_edit.EditError:
        raise TestInputError("candidate") from None
    if verified != candidate:
        raise TestInputError("candidate")
    files[candidate.path] = (mode, verified.replacement.encode("utf-8"))
    _check_archive_size(files)

    output = io.BytesIO()
    with tarfile.open(
        fileobj=output, mode="w", format=tarfile.USTAR_FORMAT, encoding="ascii"
    ) as archive:
        for path, (mode, data) in sorted(files.items()):
            member = tarfile.TarInfo(path)
            member.mode = mode
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return output.getvalue()
