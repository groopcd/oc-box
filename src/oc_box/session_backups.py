"""Encrypted, bounded native V2 session-tree history; never workspace backups.

The caller supplies a SessionCatalog bound to an already verified connection and
foreground TTY for age prompts. Nothing here discovers/starts services, reads a
database, accesses credentials, runs restored work, or deletes sessions. This is
not a transaction: process-local activity checks cannot exclude other servers.

Format 1 is an uncompressed strict tar of key.age, manifest.age, sessions.age.
Only ciphertext is staged on disk. The encrypted manifest authenticates component
sizes/checksums; age authenticates the manifest itself. Plain history (64 MiB
encoded maximum, 50 sessions) and identities remain in memory. Python/age memory
is not guaranteed to be securely erased. Restores require a single-use in-memory
review plan in the same process, and create fresh unprivileged native IDs only.
"""

import contextlib
import copy
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
from urllib.parse import quote, urlsplit

if __package__:
    from . import host_file_open_policy
    from . import opencode_v2_io as bridge
    from . import tui_sessions as sessions
else:
    import host_file_open_policy
    import opencode_v2_io as bridge
    import tui_sessions as sessions


FORMAT = "oc-box-session-backup"
VERSION = 1
MAX_HISTORY = 64 * 1024 * 1024
MAX_SESSIONS = 50
MAX_MESSAGES = 100000
MAX_METADATA = 128 * 1024
MAX_KEY = 64 * 1024
MAX_CIPHERTEXT = MAX_HISTORY + 2 * 1024 * 1024
MAX_ENVELOPE = MAX_CIPHERTEXT + MAX_METADATA + MAX_KEY + 10240
ENTRIES = ("key.age", "manifest.age", "sessions.age")
MESSAGE_TYPES = frozenset(
    (
        "user",
        "synthetic",
        "system",
        "skill",
        "shell",
        "assistant",
        "compaction",
        "idle",
        "agent-switched",
        "model-switched",
        "location-switched",
    )
)


class SessionBackupError(RuntimeError):
    """Fixed category and fresh-ID recovery metadata, never native error text.

    created_ids are observed new IDs, not a claim that their history verified.
    attempted_ids also includes imports whose outcome could not be established.
    No automatic rollback is attempted; existing/source history is never deleted.
    """

    def __init__(self, reason, *, created_ids=(), attempted_ids=()):
        self.reason = reason
        self.created_ids = tuple(created_ids)
        self.attempted_ids = tuple(attempted_ids)
        super().__init__(f"Session backup operation refused ({reason}).")


def _fail(reason):
    raise SessionBackupError(reason) from None


def _gate(*, read_only=False, demo=False, inspect_only=False):
    if demo:
        _fail("demo-disabled")
    if read_only and not inspect_only:
        _fail("read-only")


def _json(value, limit=MAX_HISTORY):
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
    except (ValueError, TypeError, RecursionError, UnicodeError):
        _fail("invalid-history")
    if len(encoded) > limit:
        _fail("history-limit")
    return encoded


def _pairs(values):
    result = {}
    for key, value in values:
        if key in result:
            _fail("duplicate-json-field")
        result[key] = value
    return result


def _decode(value):
    try:
        return json.loads(
            value,
            object_pairs_hook=_pairs,
            parse_constant=lambda _value: _fail("invalid-history"),
        )
    except (ValueError, UnicodeError, RecursionError):
        _fail("invalid-history")


def _catalog(catalog):
    if not isinstance(catalog, sessions.SessionCatalog):
        _fail("invalid-catalog")
    try:
        catalog._validate_binding()
    except sessions.CatalogError:
        _fail("origin-changed")


def _domain(function, *args):
    try:
        return function(*args)
    except sessions.CatalogError as error:
        raise SessionBackupError(error.reason) from None
    except SessionBackupError:
        raise
    except Exception:
        _fail("native-operation-failed")


def _inventory(catalog):
    _catalog(catalog)
    return _domain(sessions.list_sessions, catalog.request)


def _quiet(catalog, identities):
    _catalog(catalog)
    return _domain(catalog._idle, identities)


def _unchanged(catalog, selected):
    for item in selected:
        _domain(catalog._unchanged, item)


def _export(catalog, ident):
    return _export_readback(catalog.request, ident)


def _export_readback(native_request, ident):
    # checked_export intentionally preserves native's count-only interrupted
    # history annotation. Bound its transport and refuse incomplete pagination,
    # including empty pages with a non-null cursor (which older bridges stop at).
    pages, projected_bytes, projected_count = 0, 0, 0

    def request(method, path, body=None):
        nonlocal pages, projected_bytes, projected_count
        value = _domain(sessions._call, native_request, method, path, body)
        if urlsplit(path).path.endswith("/message"):
            pages += 1
            if not sessions._stock_terminal_page(value) and (
                not isinstance(value, dict)
                or not isinstance(value.get("data"), list)
                or not isinstance(value.get("cursor"), dict)
                or "next" not in value["cursor"]
                or (not value["data"] and value["cursor"]["next"] is not None)
            ):
                _fail("incomplete-history")
            projected_bytes += len(_json(value["data"]))
            projected_count += len(value["data"])
            if (
                pages > sessions.MAX_PAGES
                or projected_bytes > MAX_HISTORY
                or projected_count > MAX_MESSAGES
            ):
                _fail("history-limit")
        elif path.endswith("/export"):
            _json(value)
        return value

    try:
        value = bridge.checked_export(request, ident)
    except bridge.FixedError as error:
        _fail(
            "unsettled-history"
            if str(error) in bridge.PENDING_MESSAGES
            else "invalid-native-history"
        )
    except SessionBackupError:
        raise
    except Exception:
        _fail("invalid-native-history")
    _json(value)
    return value


def _directory(value):
    return (
        sessions._directory(value)
        and ".." not in value.split("/")
        and "." not in value.split("/")
    )


def _validate_tree(payload, *, require_order=True):
    if (
        not isinstance(payload, dict)
        or set(payload) != {"source", "sessions"}
        or not isinstance(payload["source"], dict)
        or set(payload["source"]) != {"origin", "store", "id"}
        or not isinstance(payload["sessions"], list)
        or not 1 <= len(payload["sessions"]) <= MAX_SESSIONS
    ):
        _fail("invalid-session-tree")
    source = payload["source"]
    _domain(sessions.session_identity, source["origin"], source["store"], source["id"])
    infos, ids, message_ids, total_messages = [], set(), set(), 0
    for exported in payload["sessions"]:
        if (
            not isinstance(exported, dict)
            or set(exported) - {"info", "messages", bridge.INTERRUPTED}
            or not isinstance(exported.get("messages"), list)
        ):
            _fail("invalid-history")
        info = _domain(sessions.normalize_session, exported.get("info"))
        if info["id"] in ids:
            _fail("duplicate-session")
        ids.add(info["id"])
        infos.append(info)
        if bridge.INTERRUPTED in exported:
            count = exported[bridge.INTERRUPTED]
            if (
                not isinstance(count, dict)
                or set(count) != {"assistant"}
                or type(count["assistant"]) is not int
                or count["assistant"] < 1
                or count["assistant"] > MAX_MESSAGES
            ):
                _fail("invalid-interrupted-count")
        for message in exported["messages"]:
            if (
                not isinstance(message, dict)
                or not isinstance(message.get("id"), str)
                or not re.fullmatch(r"msg_[A-Za-z0-9_-]+", message["id"])
                or message["id"] in message_ids
                or not isinstance(message.get("type"), str)
                or message.get("type") not in MESSAGE_TYPES
                or not isinstance(message.get("time"), dict)
                or type(message["time"].get("created")) not in (int, float)
            ):
                _fail("invalid-message")
            content = message.get("content", [])
            if message["type"] == "assistant" and (
                not isinstance(content, list)
                or any(not isinstance(part, dict) for part in content)
                or any(
                    part.get("type") == "tool"
                    and not isinstance(part.get("state"), dict)
                    for part in content
                )
            ):
                _fail("invalid-message")
            if (
                (
                    message["type"] in ("shell", "compaction")
                    and message.get("status") == "running"
                )
                or (
                    message["type"] == "assistant"
                    and message["time"].get("completed") is None
                )
                or (
                    message["type"] == "assistant"
                    and any(
                        part.get("type") == "tool"
                        and part.get("state", {}).get("status")
                        in ("running", "streaming")
                        for part in content
                        if isinstance(part, dict)
                    )
                )
            ):
                _fail("unsettled-history")
            message_ids.add(message["id"])
            total_messages += 1
            if total_messages > MAX_MESSAGES:
                _fail("history-limit")
    ordered = _domain(sessions._descendants, infos, source["id"])
    if len(ordered) != len(infos) or (require_order and ordered != infos):
        _fail("invalid-session-tree")
    return infos


def _review(payload):
    infos = _validate_tree(payload)
    return {
        "format": FORMAT,
        "format_version": VERSION,
        "source": copy.deepcopy(payload["source"]),
        "sessions": copy.deepcopy(infos),
        "session_count": len(infos),
        "message_count": sum(len(item["messages"]) for item in payload["sessions"]),
        "interrupted_assistant_count": sum(
            item.get(bridge.INTERRUPTED, {}).get("assistant", 0)
            for item in payload["sessions"]
        ),
    }


@contextlib.contextmanager
def _parent(path, *, writing=False):
    # Anchor every ancestor by directory descriptor; O_NOFOLLOW on the final
    # file alone would still follow symlinked parents. Do not create directories.
    path = Path(path).expanduser().absolute()
    if ".." in path.parts or path.name in ("", ".", ".."):
        _fail("unsafe-path")
    descriptor = None
    ancestor = (
        getattr(os, "O_PATH", os.O_RDONLY)
        | os.O_DIRECTORY
        | os.O_CLOEXEC
        | os.O_NOFOLLOW
    )
    leaf_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    parts = path.parent.parts[1:]
    try:
        descriptor = os.open("/", ancestor if parts else leaf_flags)
        for index, component in enumerate(parts, 1):
            child = os.open(
                component,
                leaf_flags if index == len(parts) else ancestor,
                dir_fd=descriptor,
            )
            os.close(descriptor)
            descriptor = child
        info = os.fstat(descriptor)
        if writing and (
            info.st_uid != os.getuid()
            or host_file_open_policy.writable_by_others(info, descriptor)
        ):
            _fail("unsafe-output-directory")
        yield descriptor, path.name
    except OSError:
        _fail("file-operation-failed")
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _absent(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    _fail("output-exists")


def _crypto(function, *args, **kwargs):
    crypto = _crypto_module()

    try:
        return function(*args, **kwargs)
    except crypto.BackupError:
        _fail("encryption-failed")
    except OSError:
        _fail("encryption-failed")


def _crypto_module():
    if __package__:
        from . import backup_crypto
    else:
        import backup_crypto
    return backup_crypto


def _decrypt(path, private, limit):
    """Bound decrypted output as it arrives, without changing old crypto limits.

    A pipe and nonblocking bounded reads avoid letting age fill an unbounded
    memfd before checking the size. Errors are discarded, never displayed.
    Key-envelope TTY prompts remain the existing load_key implementation.
    """
    crypto = _crypto_module()

    process = None
    with crypto.memory_file(private) as identity:
        try:
            process = subprocess.Popen(
                [
                    "age",
                    "--decrypt",
                    "--identity",
                    f"/proc/self/fd/{identity.fileno()}",
                    str(path),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=crypto.environment(),
                pass_fds=(identity.fileno(),),
                start_new_session=True,
            )
            os.set_blocking(process.stdout.fileno(), False)
            result = bytearray()
            deadline = time.monotonic() + 120
            while True:
                if time.monotonic() >= deadline:
                    _fail("decryption-timeout")
                if not select.select([process.stdout], [], [], 0.1)[0]:
                    continue
                chunk = os.read(
                    process.stdout.fileno(), min(65536, limit + 1 - len(result))
                )
                if not chunk:
                    break
                result.extend(chunk)
                if len(result) > limit:
                    _fail("history-limit")
            if process.wait(timeout=3):
                _fail("decryption-failed")
            return bytes(result)
        except (OSError, subprocess.SubprocessError):
            _fail("decryption-failed")
        finally:
            if process is not None:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
                process.stdout.close()


def _pack(directory, output):
    with tarfile.open(
        fileobj=output, mode="w|", format=tarfile.USTAR_FORMAT
    ) as archive:
        for name in ENTRIES:
            path = directory / name
            info = tarfile.TarInfo(name)
            info.mode, info.size = 0o600, path.stat().st_size
            with path.open("rb") as source:
                archive.addfile(info, source)


def _unpack(source, directory):
    # Parse just three ordinary USTAR records. tarfile's generic parser accepts
    # PAX/GNU extensions and trailing concatenated archives; this format does not.
    for expected in ENTRIES:
        header = source.read(512)
        try:
            member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        except (tarfile.TarError, ValueError, UnicodeError):
            _fail("invalid-envelope")
        limit = (
            MAX_KEY
            if expected == "key.age"
            else MAX_METADATA
            if expected == "manifest.age"
            else MAX_CIPHERTEXT
        )
        if (
            member.name != expected
            or member.type != tarfile.REGTYPE
            or member.linkname
            or member.size <= 0
            or member.size > limit
            or member.mode != 0o600
            or member.uid
            or member.gid
            or header[257:263] != b"ustar\x00"
        ):
            _fail("invalid-envelope")
        with (directory / expected).open("xb") as output:
            os.chmod(output.fileno(), 0o600)
            remaining = member.size
            while remaining:
                chunk = source.read(min(65536, remaining))
                if not chunk:
                    _fail("truncated-envelope")
                output.write(chunk)
                remaining -= len(chunk)
        padding = source.read((-member.size) % 512)
        if any(padding) or len(padding) != (-member.size) % 512:
            _fail("invalid-envelope")
    trailing = source.read(10241)
    if len(trailing) < 1024 or len(trailing) > 10240 or any(trailing):
        _fail("invalid-envelope")


class _CiphertextReader:
    """Measure the very bytes unpacked, without a second pathname read."""

    def __init__(self, stream):
        self.stream = stream
        self.size = 0
        self.digest = hashlib.sha256()

    def read(self, size):
        chunk = self.stream.read(size)
        self.size += len(chunk)
        self.digest.update(chunk)
        return chunk

    def identity(self):
        return _VerifiedStudioCiphertext(self.size, self.digest.hexdigest())


def _recheck_studio_input(path, parent, reviewed_file):
    with _parent(path) as (reopened, canonical):
        named = os.stat(canonical, dir_fd=reopened, follow_symlinks=False)
        if (
            not os.path.samestat(os.fstat(parent), os.fstat(reopened))
            or list(_crypto_module()._file_stamp(named)) != reviewed_file
        ):
            _fail("selection-changed")


def _load(
    path,
    identities,
    *,
    reviewed_parent=None,
    reviewed_file=None,
    verify_ciphertext=None,
):
    if verify_ciphertext is not None and (
        type(reviewed_parent) is not list
        or len(reviewed_parent) != 2
        or type(reviewed_file) is not list
        or len(reviewed_file) != 5
        or any(type(value) is not int for value in (*reviewed_parent, *reviewed_file))
    ):
        _fail("selection-changed")
    crypto = _crypto_module()

    with (
        _parent(path) as (parent, name),
        tempfile.TemporaryDirectory(
            prefix="oc-box-encrypted-sessions-", dir=crypto.scratch_directory()
        ) as temporary,
    ):
        directory = Path(temporary)
        try:
            if reviewed_parent is not None:
                parent_info = os.fstat(parent)
                if [parent_info.st_dev, parent_info.st_ino] != reviewed_parent:
                    _fail("selection-changed")
            fd = os.open(
                name,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=parent,
            )
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_nlink != 1
                    or info.st_mode & 0o077
                    or info.st_size > MAX_ENVELOPE
                ):
                    _fail("unsafe-input")
                if (
                    reviewed_file is not None
                    and list(crypto._file_stamp(info)) != reviewed_file
                ):
                    _fail("selection-changed")
                reader = (
                    source if verify_ciphertext is None else _CiphertextReader(source)
                )
                _unpack(reader, directory)
                if (
                    reviewed_file is not None
                    and list(crypto._file_stamp(os.fstat(source.fileno())))
                    != reviewed_file
                ):
                    _fail("selection-changed")
                if verify_ciphertext is not None:
                    if (
                        stat.S_IMODE(info.st_mode) != 0o600
                        or reader.size != info.st_size
                    ):
                        _fail("selection-changed")
                    _recheck_studio_input(path, parent, reviewed_file)
                    verify_ciphertext(reader.identity())
        except OSError:
            _fail("file-operation-failed")
        _crypto(crypto.tools)
        private = _crypto(crypto.load_key, directory / "key.age", identities)
        manifest = _decode(_decrypt(directory / "manifest.age", private, MAX_METADATA))
        if (
            not isinstance(manifest, dict)
            or set(manifest) != {"format", "format_version", "components", "review"}
            or manifest.get("format") != FORMAT
            or type(manifest.get("format_version")) is not int
            or manifest["format_version"] != VERSION
            or not isinstance(manifest.get("components"), dict)
            or set(manifest["components"]) != {"key.age", "sessions.age"}
        ):
            _fail("unsupported-format")
        for component in ("key.age", "sessions.age"):
            if manifest["components"][component] != crypto.digest(
                directory / component
            ):
                _fail("ciphertext-mismatch")
        payload = _decode(_decrypt(directory / "sessions.age", private, MAX_HISTORY))
        if _review(payload) != manifest["review"]:
            _fail("manifest-mismatch")
        if verify_ciphertext is not None:
            try:
                _recheck_studio_input(path, parent, reviewed_file)
            except OSError:
                _fail("selection-changed")
        return payload


def _stage_tree(directory, payload, review, recipients, minimum, *, protect=None):
    crypto = _crypto_module()
    _, recipient = _crypto(
        crypto.generate_key,
        tuple(recipients),
        directory / "key.age",
        minimum=minimum,
        **({"protect": protect} if protect is not None else {}),
    )
    _crypto(crypto.encrypt_bytes, _json(payload), recipient, directory / "sessions.age")
    manifest = {
        "format": FORMAT,
        "format_version": VERSION,
        "review": review,
        "components": {
            entry: crypto.digest(directory / entry)
            for entry in ("key.age", "sessions.age")
        },
    }
    _crypto(
        crypto.encrypt_bytes,
        _json(manifest, MAX_METADATA // 2),
        recipient,
        directory / "manifest.age",
    )


class _PackedCiphertext:
    """Measure the bounded tar bytes accepted by the unnamed output."""

    def __init__(self, stream):
        self.stream = stream
        self.size = 0
        self.digest = hashlib.sha256()

    def write(self, data):
        count = len(data)
        if self.size + count > MAX_ENVELOPE:
            _fail("envelope-limit")
        if self.stream.write(data) != count:
            _fail("file-operation-failed")
        self.size += count
        self.digest.update(data)
        return count


@dataclass(frozen=True, slots=True, repr=False)
class _VerifiedStudioCiphertext:
    size: int
    sha256: str


def _verify_studio_archive(output, parent, fd, size, digest):
    stamp = _crypto_module()._file_stamp
    named_fd = os.open(
        output.name,
        os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
        dir_fd=parent,
    )
    try:
        info = os.fstat(named_fd)
        if (
            not os.path.samestat(info, os.fstat(fd))
            or not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_size != size
        ):
            _fail("publication-unconfirmed")
        actual = hashlib.sha256()
        remaining = size
        while remaining:
            chunk = os.read(named_fd, min(remaining, 1024 * 1024))
            if not chunk:
                _fail("publication-unconfirmed")
            actual.update(chunk)
            remaining -= len(chunk)
        if os.read(named_fd, 1) or actual.digest() != digest:
            _fail("publication-unconfirmed")

        with _parent(output, writing=True) as (reopened, name):
            if not os.path.samestat(os.fstat(parent), os.fstat(reopened)):
                _fail("publication-unconfirmed")
            named = os.stat(name, dir_fd=reopened, follow_symlinks=False)
            current = os.fstat(named_fd)
            expected = stamp(info)
            if (
                stamp(named) != expected
                or stamp(current) != expected
                or current.st_mode != info.st_mode
                or current.st_uid != info.st_uid
                or current.st_nlink != info.st_nlink
            ):
                _fail("publication-unconfirmed")
    finally:
        os.close(named_fd)


def _publish_studio_tree(output, parent_identity, payload, *, protect):
    """Encrypted, exact-output publication for the verified retained writer."""
    if __package__:
        from . import backups
    else:
        import backups

    review = _review(payload)
    with _parent(output, writing=True) as (parent, name):
        info = os.fstat(parent)
        if (info.st_dev, info.st_ino) != parent_identity:
            _fail("selection-changed")
        _absent(parent, name)
        with backups._unnamed_archive(parent) as fd:
            os.fchmod(fd, 0o600)
            with tempfile.TemporaryDirectory(
                prefix="oc-box-encrypted-sessions-"
            ) as temporary:
                directory = Path(temporary)
                _stage_tree(directory, payload, review, (), None, protect=protect)
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    packed = _PackedCiphertext(stream)
                    _pack(directory, packed)
                    stream.flush()
                    os.fsync(stream.fileno())
            if not 0 < packed.size == os.fstat(fd).st_size:
                _fail("file-operation-failed")
            digest = packed.digest.digest()
            with _parent(output, writing=True) as (reopened, _):
                if not os.path.samestat(info, os.fstat(reopened)):
                    _fail("selection-changed")
            backups._link_archive(fd, parent, name)
            # A failed check after linking cannot take back the published name.
            try:
                os.fsync(parent)
                _verify_studio_archive(output, parent, fd, packed.size, digest)
            except (OSError, SessionBackupError):
                _fail("publication-unconfirmed")
            return _VerifiedStudioCiphertext(packed.size, digest.hex())


def backup(
    catalog,
    session_id,
    output,
    *,
    recipients=(),
    minimum=None,
    read_only=False,
    demo=False,
):
    """Export one selected native tree across all project filters, always age encrypted.

    Existing output, unknown ownership, incomplete inventory, active/unsettled or
    changed history refuses. Idle persistent PTYs are intentionally not deleted
    or treated as active. No delete preview/token or managed-child fence is used.
    """
    _gate(read_only=read_only, demo=demo)
    _catalog(catalog)
    with _parent(output, writing=True) as (parent, name):
        _absent(parent, name)
        selected = _domain(sessions._descendants, _inventory(catalog), session_id)
        if len(selected) > MAX_SESSIONS:
            _fail("session-limit")
        previous = catalog._snapshots.get(session_id)
        if previous is not None and previous != selected[0]:
            _fail("snapshot-changed")
        ownership = _quiet(catalog, [item["id"] for item in selected])
        payload = {
            "source": {
                "origin": catalog.origin,
                "store": catalog.store,
                "id": session_id,
            },
            "sessions": [],
        }
        for item in selected:
            _unchanged(catalog, [item])
            exported = _export(catalog, item["id"])
            if _domain(sessions.normalize_session, exported.get("info")) != item:
                _fail("snapshot-changed")
            payload["sessions"].append(exported)
            _json(payload)
            _unchanged(catalog, [item])
            if _quiet(catalog, [entry["id"] for entry in selected]) != ownership:
                _fail("ownership-changed")
        if _domain(sessions._descendants, _inventory(catalog), session_id) != selected:
            _fail("snapshot-changed")
        for item, exported in zip(selected, payload["sessions"], strict=True):
            if _export(catalog, item["id"]) != exported:
                _fail("snapshot-changed")
        _unchanged(catalog, selected)
        if _quiet(catalog, [item["id"] for item in selected]) != ownership:
            _fail("ownership-changed")
        if _domain(sessions._descendants, _inventory(catalog), session_id) != selected:
            _fail("snapshot-changed")
        _unchanged(catalog, selected)
        review = _review(payload)

        temporary_name = ".ocsession-" + secrets.token_hex(16)
        created = False
        try:
            with tempfile.TemporaryDirectory(
                prefix="oc-box-encrypted-sessions-",
                dir=_crypto_module().scratch_directory(),
            ) as temporary:
                directory = Path(temporary)
                _stage_tree(directory, payload, review, recipients, minimum)
                descriptor = os.open(
                    temporary_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=parent,
                )
                created = True
                with os.fdopen(descriptor, "wb") as destination:
                    os.fchmod(destination.fileno(), 0o600)
                    _pack(directory, destination)
                    destination.flush()
                    os.fsync(destination.fileno())
                # link is atomic and refuses *all* existing targets, including
                # symlinks. Never use replace, rename-overwrite or --force.
                os.link(
                    temporary_name,
                    name,
                    src_dir_fd=parent,
                    dst_dir_fd=parent,
                    follow_symlinks=False,
                )
                os.fsync(parent)
        except FileExistsError:
            _fail("output-exists")
        except OSError:
            _fail("file-operation-failed")
        finally:
            if created:
                os.unlink(temporary_name, dir_fd=parent)
    return {
        **review,
        "warning": sessions.PROCESS_LOCAL_WARNING
        if ownership == "process-local"
        else "",
    }


def inspect(
    input,
    *,
    identities=(),
    read_only=False,
    demo=False,
    reviewed_parent=None,
    reviewed_file=None,
):
    """Return only review metadata, enforcing any supplied pins on the actual read."""
    _gate(read_only=read_only, demo=demo, inspect_only=True)
    payload = _load(
        input,
        tuple(identities),
        reviewed_parent=reviewed_parent,
        reviewed_file=reviewed_file,
    )
    return _review(payload)


class RestorePlan:
    """Opaque same-process review, not serializable storage or an import payload.

    Call close() to discard unconfirmed plaintext promptly. The caller must show
    review and obtain explicit confirmation before restore(catalog, plan).
    """

    __slots__ = (
        "_catalog",
        "_binding",
        "_inventory",
        "_ownership",
        "_payload",
        "_review",
        "_digest",
        "_used",
        "_pid",
    )

    def __init__(self, catalog, inventory, ownership, payload, review):
        self._catalog = catalog
        self._binding = (catalog.request, catalog.origin, catalog.store)
        self._inventory, self._ownership = inventory, ownership
        self._payload, self._review = payload, review
        self._digest = hashlib.sha256(
            _json([inventory, ownership, payload, review], MAX_HISTORY * 2)
        ).digest()
        self._used, self._pid = False, os.getpid()

    @property
    def review(self):
        return copy.deepcopy(self._review)

    def close(self):
        self._used = True
        self._payload = None


def _fresh(prefix, used):
    for _ in range(10):
        ident = prefix + "_" + secrets.token_hex(16)
        if ident not in used:
            used.add(ident)
            return ident
    _fail("identity-collision")


def _studio_fresh_id(prefix, ident):
    return type(ident) is str and re.fullmatch(prefix + r"_[0-9a-f]{32}", ident)


def _require_studio_inline_history(message):
    # Stock 2.4.1 import may externalize user files or tool file results
    # into additional native blob tables. The current delta proof does not
    # admit those effects. Keep the archive intact and refuse instead.
    if "files" in message and message["files"] != []:
        _fail("native-restore-media-unverified")
    content = message.get("content")
    if type(content) is not list:
        return
    for part in content:
        if type(part) is dict and part.get("type") == "tool":
            state = part.get("state")
            items = state.get("content") if type(state) is dict else None
            if items is not None and (
                type(items) is not list
                or any(
                    type(item) is not dict or item.get("type") == "file"
                    for item in items
                )
            ):
                _fail("native-restore-media-unverified")


def _imports(payload, directory, used, *, project_id="global"):
    # Fresh also means different from the source even when restoring into an
    # otherwise empty, unrelated store.
    used.update(item["info"]["id"] for item in payload["sessions"])
    used.update(
        message["id"] for item in payload["sessions"] for message in item["messages"]
    )
    session_ids = {
        item["info"]["id"]: _fresh("ses", used) for item in payload["sessions"]
    }
    message_ids = {
        message["id"]: _fresh("msg", used)
        for item in payload["sessions"]
        for message in item["messages"]
    }
    result = []
    for item in payload["sessions"]:
        old = item["info"]
        provenance = {
            "version": VERSION,
            "source": {**payload["source"], "id": old["id"]},
        }
        if bridge.INTERRUPTED in item:
            provenance["interrupted"] = copy.deepcopy(item[bridge.INTERRUPTED])
        # Deliberately construct rather than deleting a list of known privileges.
        # No source agent/model, auth/config, managed-archive marker, shell/job,
        # fork/revert, permissions, arbitrary metadata or subpath is reactivated.
        info = {
            "id": session_ids[old["id"]],
            "projectID": project_id,
            "location": {"directory": directory},
            "title": old.get("title", "Session"),
            "time": {
                key: old["time"][key]
                for key in ("created", "updated", "archived")
                if key in old["time"]
            },
            "permissions": [],
            "cost": 0,
            "tokens": {
                "input": 0,
                "output": 0,
                "reasoning": 0,
                "cache": {"read": 0, "write": 0},
            },
            "metadata": {"oc-box.session-backup": provenance},
        }
        parent = session_ids.get(old.get("parentID"))
        if parent:
            info["parentID"] = parent
        messages = copy.deepcopy(item["messages"])
        for message in messages:
            message["id"] = message_ids[message["id"]]
            # Only known structural references: never rewrite arbitrary user text
            # or opaque tool/provider payloads that happen to contain an old ID.
            if "sessionID" in message:
                message["sessionID"] = info["id"]
            metadata = message.get("metadata")
            if message["type"] == "compaction" and isinstance(metadata, dict):
                if "keepID" in metadata:
                    if (
                        not isinstance(metadata["keepID"], str)
                        or metadata["keepID"] not in message_ids
                    ):
                        _fail("foreign-message-reference")
                    metadata["keepID"] = message_ids[metadata["keepID"]]
        result.append(
            {"info": info, "messages": messages, "location": {"directory": directory}}
        )
    return result


def _validate_studio_root_requests(requests, *, workspace, project, directory):
    """Bind the host's prepared request grammar to the independently read scope."""
    location = {"directory": directory}
    fixed_info = {
        "projectID": project,
        "location": location,
        "permissions": [],
        "cost": 0,
        "tokens": {
            "input": 0,
            "output": 0,
            "reasoning": 0,
            "cache": {"read": 0, "write": 0},
        },
    }

    def require(condition):
        if not condition:
            _fail("invalid-restore-requests")

    require(
        type(requests) is list
        and 1 <= len(requests) <= MAX_SESSIONS
        and type(workspace) is str
        and re.fullmatch(r"[0-9a-f]{32}", workspace)
        and type(project) is str
        and project != "global"
        and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", project)
        and _directory(directory)
    )
    originals, targets, parts = set(), set(), []
    for request in requests:
        require(
            type(request) is dict
            and request.keys() == {"info", "messages", "location"}
            and request["location"] == location
            and type(info := request["info"]) is dict
            and type(request["messages"]) is list
        )
        permitted = fixed_info.keys() | {"id", "title", "time", "metadata"}
        if targets:
            permitted |= {"parentID"}
        require(
            info.keys() == permitted
            and _studio_fresh_id("ses", ident := info["id"])
            and ident not in targets
            and (
                not targets
                or (
                    _studio_fresh_id("ses", info["parentID"])
                    and info["parentID"] in targets
                )
            )
            and _json({key: info[key] for key in fixed_info}) == _json(fixed_info)
            and type(times := info["time"]) is dict
            and times.keys()
            in ({"created", "updated"}, {"created", "updated", "archived"})
            and type(metadata := info["metadata"]) is dict
            and metadata.keys() == {"oc-box.session-backup"}
            and type(provenance := metadata["oc-box.session-backup"]) is dict
            and provenance.keys()
            in ({"version", "source"}, {"version", "source", "interrupted"})
            and type(provenance.get("version")) is int
            and provenance["version"] == VERSION
            and type(source := provenance.get("source")) is dict
            and source.keys() == {"origin", "store", "id"}
            and source["origin"] == "workspace"
            and source["store"] == workspace
            and type(old_id := source["id"]) is str
            and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", old_id)
            and old_id not in originals
        )
        part = {"info": info, "messages": request["messages"]}
        if "interrupted" in provenance:
            part[bridge.INTERRUPTED] = provenance["interrupted"]
        parts.append(part)
        targets.add(ident)
        originals.add(old_id)
    require(targets.isdisjoint(originals))
    _validate_tree(
        {
            "source": {
                "origin": "workspace",
                "store": workspace,
                "id": parts[0]["info"]["id"],
            },
            "sessions": parts,
        },
        require_order=False,
    )
    message_ids = {message["id"] for part in parts for message in part["messages"]}
    for part in parts:
        for message in part["messages"]:
            require(
                _studio_fresh_id("msg", message["id"])
                and message.get("sessionID", part["info"]["id"]) == part["info"]["id"]
            )
            _require_studio_inline_history(message)
            metadata = message.get("metadata")
            if (
                message["type"] == "compaction"
                and type(metadata) is dict
                and "keepID" in metadata
            ):
                keep = metadata["keepID"]
                require(type(keep) is str and keep in message_ids)


def _decode_studio_root_requests(
    payload, *, member_count, workspace, project, directory
):
    """Decode just one canonical prepared batch inside the retained frame limit."""
    if __package__:
        from .web_studio_guest_prepared_wire import RESTORE_LIMIT
    else:
        from web_studio_guest_prepared_wire import RESTORE_LIMIT

    if (
        type(payload) is not bytes
        or not 1 <= len(payload) <= RESTORE_LIMIT
        or type(member_count) is not int
        or not 1 <= member_count <= MAX_SESSIONS
    ):
        _fail("invalid-restore-requests")
    requests = _decode(payload)
    if (
        type(requests) is not list
        or len(requests) != member_count
        or _json(requests, RESTORE_LIMIT) != payload
    ):
        _fail("invalid-restore-requests")
    _validate_studio_root_requests(
        requests, workspace=workspace, project=project, directory=directory
    )
    return requests


def prepare_restore(
    catalog,
    input,
    directory,
    *,
    identities=(),
    read_only=False,
    demo=False,
    reviewed_parent=None,
    reviewed_file=None,
):
    """Decrypt/validate first, then bind a metadata-only review to a quiet target.

    Enforce supplied archive identities on the descriptor-based read before unlock.
    No import occurs here. Keep this object only in the foreground child and
    pass it to restore after the user confirms its review, or close on cancel.
    """
    _gate(read_only=read_only, demo=demo)
    _catalog(catalog)
    if not _directory(directory):
        _fail("invalid-directory")
    directory = "/" + "/".join(part for part in directory.split("/") if part)
    payload = _load(
        input,
        tuple(identities),
        reviewed_parent=reviewed_parent,
        reviewed_file=reviewed_file,
    )
    review = _review(payload)
    inventory = _inventory(catalog)
    ownership = _quiet(catalog, [item["id"] for item in inventory])
    _unchanged(catalog, inventory)
    imports = _imports(payload, directory, {item["id"] for item in inventory})
    review.update(
        {
            "destination": {
                "origin": catalog.origin,
                "store": catalog.store,
                "directory": directory,
            },
            "created_ids": [item["info"]["id"] for item in imports],
            "warning": sessions.PROCESS_LOCAL_WARNING
            if ownership == "process-local"
            else "",
        }
    )
    return RestorePlan(catalog, inventory, ownership, imports, review)


def _verify(catalog, expected, *, exact_project=False):
    return _verify_readback(catalog.request, expected, exact_project=exact_project)


def _studio_root_info(info):
    """Keep immutable restore metadata, excluding only the native update stamp."""
    required = {
        "id",
        "projectID",
        "location",
        "title",
        "permissions",
        "metadata",
        "cost",
        "tokens",
        "time",
    }
    if (
        type(info) is not dict
        or info.keys() not in (required, required | {"parentID"})
        or type(times := info["time"]) is not dict
        or times.keys()
        not in ({"created", "updated"}, {"created", "updated", "archived"})
        or any(
            type(value) not in (int, float) or not 0 <= value <= 2**53 - 1
            for value in times.values()
        )
        or type(info["cost"]) not in (int, float)
        or info["cost"] != 0
    ):
        _fail("import-verification-failed")
    return {
        **info,
        "cost": 0,
        "time": {
            name: float(value) for name, value in times.items() if name != "updated"
        },
    }


def _verify_readback(request, expected, *, exact_project=False):
    ident = expected["info"]["id"]
    info = _domain(
        sessions._call, request, "GET", "/api/session/" + quote(ident, safe="")
    )
    info = info.get("data") if isinstance(info, dict) else None
    if not isinstance(info, dict):
        _fail("import-verification-failed")
    actual = _export_readback(request, ident)
    if exact_project:
        reviewed = _json(_studio_root_info(expected["info"]))
    for observed in (info, actual.get("info", {})):
        if not isinstance(observed, dict):
            _fail("import-verification-failed")
        if exact_project:
            if (
                observed.get("projectID") != expected["info"]["projectID"]
                or "workspaceID" in observed
            ):
                _fail("native-scope-unverified")
            if _json(_studio_root_info(observed)) != reviewed:
                _fail("import-verification-failed")
            continue
        for key in ("id", "location", "title", "permissions", "metadata", "parentID"):
            if observed.get(key) != expected["info"].get(key):
                _fail("import-verification-failed")
        if any(
            key in observed for key in ("fork", "revert", "agent", "model", "subpath")
        ):
            _fail("import-verification-failed")
        # Native stamps updated on import. Creation/archive state and zeroed
        # accounting must nevertheless agree; no busy/idle state is revived.
        if (
            not isinstance(observed.get("time"), dict)
            or any(
                observed["time"].get(key) != expected["info"]["time"].get(key)
                for key in ("created", "archived", "busy", "idle")
            )
            or any(
                observed.get(key) != expected["info"][key] for key in ("cost", "tokens")
            )
        ):
            _fail("import-verification-failed")
    if actual.get("messages") != expected["messages"] or bridge.INTERRUPTED in actual:
        _fail("import-verification-failed")


def _studio_inventory(request, *, project=None, directory=None):
    pages = 0
    scope_query = (
        "" if project is None else "&project=" + quote(project, safe="") + "&subpath="
    )

    def bounded_inventory(method, route):
        nonlocal pages
        pages += 1
        if method != "GET" or pages > 32:
            _fail("history-limit")
        page = _domain(sessions._call, request, method, route + scope_query)
        _json(page, 192 * 1024)
        if (
            type(page) is not dict
            or page.keys() != {"data", "cursor"}
            or type(rows := page["data"]) is not list
            or len(rows) > 100
        ):
            _fail("native-scope-unverified")
        if project is not None and not all(
            type(row) is dict
            and row.get("projectID") == project
            and row.get("location") == {"directory": directory}
            and "subpath" not in row
            and "workspaceID" not in row
            for row in rows
        ):
            _fail("native-scope-unverified")
        return page

    try:
        return sessions.list_sessions(bounded_inventory)
    except sessions.CatalogError:
        _fail("native-scope-unverified")


def verify_studio_fresh_ids(catalog, ids):
    """Require absence in the complete, unfiltered original private inventory."""
    _catalog(catalog)
    if catalog.origin != "workspace":
        _fail("native-scope-unverified")
    _verify_studio_fresh_ids(catalog.request, ids)


def _verify_studio_fresh_ids(request, ids):
    if (
        type(ids) is not tuple
        or not 1 <= len(ids) <= MAX_SESSIONS
        or not all(_studio_fresh_id("ses", ident) for ident in ids)
        or len(set(ids)) != len(ids)
    ):
        _fail("native-scope-unverified")
    if set(ids).intersection(row["id"] for row in _studio_inventory(request)):
        _fail("identity-collision")


def verify_studio_root_imports(catalog, expected):
    """Verify root scope and transcripts on a borrowed, pinned native endpoint.

    The positive project/empty-subpath inventory complements GET/export, which
    both omit ``subpath`` for SQL NULL and empty text. This performs only reads;
    it supplies neither an import grant nor the required durable delta check.
    """
    _catalog(catalog)
    if catalog.origin != "workspace":
        _fail("native-scope-unverified")
    _verify_studio_root_imports(catalog.request, expected)


def _verify_studio_root_imports(request, expected):
    if type(expected) is not list or not 1 <= len(expected) <= MAX_SESSIONS:
        _fail("native-scope-unverified")
    try:
        info = expected[0]["info"]
        project, directory = info["projectID"], info["location"]["directory"]
        ids = {item["info"]["id"] for item in expected}
        in_scope = len(ids) == len(expected) and all(
            item["info"]["projectID"] == project
            and item["info"]["location"] == {"directory": directory}
            and item["location"] == {"directory": directory}
            and "subpath" not in item["info"]
            and "workspaceID" not in item["info"]
            for item in expected
        )
    except (KeyError, TypeError):
        _fail("native-scope-unverified")
    if (
        not in_scope
        or not all(_studio_fresh_id("ses", ident) for ident in ids)
        or type(project) is not str
        or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", project) is None
        or project == "global"
        or not _directory(directory)
    ):
        _fail("native-scope-unverified")

    observed = _studio_inventory(request, project=project, directory=directory)
    if not ids <= {row["id"] for row in observed}:
        _fail("native-scope-unverified")
    for item in expected:
        _verify_readback(request, item, exact_project=True)


def restore(catalog, plan, *, read_only=False, demo=False):
    """Consume a confirmed plan once; never overwrite/delete or claim atomicity.

    Verification includes GET, checked export and complete inventory, not merely
    native import success. Failures carry only observed fresh IDs and attempted
    IDs for explicit operator recovery; no broad rollback or retry is performed.
    """
    _gate(read_only=read_only, demo=demo)
    _catalog(catalog)
    if (
        not isinstance(plan, RestorePlan)
        or plan._used
        or plan._pid != os.getpid()
        or plan._catalog is not catalog
        or plan._binding != (catalog.request, catalog.origin, catalog.store)
    ):
        _fail("invalid-review")
    plan._used = True
    attempted, observed = [], []
    try:
        if (
            hashlib.sha256(
                _json(
                    [plan._inventory, plan._ownership, plan._payload, plan._review],
                    MAX_HISTORY * 2,
                )
            ).digest()
            != plan._digest
        ):
            _fail("invalid-review")
        before = {item["id"]: item for item in plan._inventory}
        if _inventory(catalog) != plan._inventory:
            _fail("snapshot-changed")
        if _quiet(catalog, tuple(before)) != plan._ownership:
            _fail("ownership-changed")
        _unchanged(catalog, plan._inventory)
        for item in plan._payload:
            current = _inventory(catalog)
            if {row["id"] for row in current} != set(before) | set(observed):
                _fail("snapshot-changed")
            _unchanged(catalog, plan._inventory)
            if _quiet(catalog, tuple(before) + tuple(observed)) != plan._ownership:
                _fail("ownership-changed")
            ident = item["info"]["id"]
            if ident in {row["id"] for row in current}:
                _fail("identity-collision")
            attempted.append(ident)
            _domain(
                sessions._call,
                catalog.request,
                "POST",
                "/api/experimental/session/import",
                item,
            )
            _verify(catalog, item)
            current = _inventory(catalog)
            if {row["id"] for row in current} != set(before) | set(attempted):
                _fail("import-verification-failed")
            observed.append(ident)
            _unchanged(catalog, plan._inventory)
        for item in plan._payload:
            _verify(catalog, item)
        if _quiet(catalog, tuple(before) + tuple(observed)) != plan._ownership:
            _fail("ownership-changed")
        if {row["id"] for row in _inventory(catalog)} != set(before) | set(observed):
            _fail("import-verification-failed")
        _unchanged(catalog, plan._inventory)
        return {
            "created_ids": observed,
            "session_count": len(observed),
            "warning": plan._review["warning"],
            "atomic": False,
        }
    except KeyboardInterrupt:
        # A native POST can commit before acknowledgement. Retain the attempt
        # without probing/importing more history or rolling back any ID.
        raise SessionBackupError(
            "cancelled", created_ids=observed, attempted_ids=attempted
        ) from None
    except SessionBackupError as error:
        # A transport can fail after commit. Observe only planned/attempted fresh
        # IDs, without discovering/deleting unrelated sessions or masking failure.
        try:
            observed = [
                row["id"] for row in _inventory(catalog) if row["id"] in attempted
            ]
        except KeyboardInterrupt:
            raise SessionBackupError(
                "cancelled", created_ids=observed, attempted_ids=attempted
            ) from None
        except SessionBackupError:
            pass
        raise SessionBackupError(
            error.reason, created_ids=observed, attempted_ids=attempted
        ) from None
    finally:
        plan.close()
