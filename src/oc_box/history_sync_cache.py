"""Checksums, private history archives, and sync checkpoint validation."""

import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import stat
import time
import uuid
from pathlib import Path
from typing import NamedTuple

if __package__:
    from . import (
        history_recovery,
        workspace_control,
    )
else:
    import history_recovery
    import workspace_control


def valid_session_id(value):
    return (
        isinstance(value, str) and re.fullmatch(r"ses[A-Za-z0-9_-]+", value) is not None
    )


def _valid_sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _export_digest_context(box, data, ident, host_id, checkpoint):
    return hashlib.sha256(
        json.dumps(
            {
                "v": 1,
                "workspace_id": data.get("id"),
                "project": data.get("project"),
                "container_project": box.container_project(data),
                "session_id": ident,
                "host_id": host_id,
                "synced": checkpoint,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _export_digest_entry(box, data, ident, host_id, checkpoint, export_sha256, target):
    if (
        not valid_session_id(ident)
        or not valid_session_id(host_id)
        or not _valid_sha256(checkpoint)
        or not _valid_sha256(export_sha256)
    ):
        return None
    try:
        info = Path(target).lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
        return None
    return {
        "sha256": export_sha256,
        "ctx": box._export_digest_context(data, ident, host_id, checkpoint),
        "size": info.st_size,
    }


def _inventory_item_sha256(item):
    return hashlib.sha256(
        json.dumps(
            item, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
    ).hexdigest()


def _valid_db_hash_entry(entry):
    if not isinstance(entry, dict):
        return False
    keys = set(entry)
    if keys == {"sha256", "ctx", "size"}:
        pass
    elif keys == {"sha256", "ctx", "size", "interrupted"}:
        if entry.get("interrupted") is not True:
            return False
    else:
        return False
    return (
        _valid_sha256(entry.get("sha256"))
        and _valid_sha256(entry.get("ctx"))
        and type(entry.get("size")) is int
        and entry["size"] > 0
    )


def _db_hash_context(
    box,
    data,
    ident,
    host_id,
    checkpoint,
    schema_sha256,
    inventory_sha256,
    *,
    interrupted=False,
):
    return hashlib.sha256(
        json.dumps(
            {
                "v": 1,
                "workspace_id": data.get("id"),
                "project": data.get("project"),
                "container_project": box.container_project(data),
                "opencode_version": data.get("opencode_version"),
                "session_id": ident,
                "host_id": host_id,
                "synced": checkpoint,
                "schema_sha256": schema_sha256,
                "inventory_sha256": inventory_sha256,
                "omitted": 1 if interrupted else 0,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _db_hash_entry(
    box,
    data,
    ident,
    host_id,
    checkpoint,
    db_sha256,
    schema_sha256,
    inventory_sha256,
    target,
    *,
    interrupted=False,
):
    if (
        not valid_session_id(ident)
        or not valid_session_id(host_id)
        or not _valid_sha256(checkpoint)
        or not _valid_sha256(db_sha256)
        or not _valid_sha256(schema_sha256)
        or not _valid_sha256(inventory_sha256)
        or not isinstance(data.get("opencode_version"), str)
        or not data["opencode_version"]
    ):
        return None
    try:
        info = Path(target).lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
        return None
    entry = {
        "sha256": db_sha256,
        "ctx": box._db_hash_context(
            data,
            ident,
            host_id,
            checkpoint,
            schema_sha256,
            inventory_sha256,
            interrupted=bool(interrupted),
        ),
        "size": info.st_size,
    }
    if interrupted:
        entry["interrupted"] = True
    return entry


def _db_hashes_commitment(db_hashes, inventory_sids, ineligible):
    """Cryptographically commit to all non-ineligible db_hashes entries."""
    h = hashlib.sha256(b"oc-box-db-hashes-v1\0")
    for sid in sorted(inventory_sids):
        if sid in ineligible:
            continue
        entry = db_hashes.get(sid)
        if not _valid_db_hash_entry(entry):
            return None
        h.update(sid.encode("utf-8"))
        h.update(b"\0")
        h.update(entry["sha256"].encode("ascii"))
        h.update(b"\0")
        h.update(entry["ctx"].encode("ascii"))
        h.update(b"\0")
        h.update(str(entry["size"]).encode("ascii"))
        h.update(b"\0")
        if entry.get("interrupted") is True:
            h.update(b"interrupted\0")
    return h.hexdigest()


def _db_snapshot_stamp_context(
    box,
    data,
    disk_state_sha256,
    schema_sha256,
    inventory_sids_sha256,
    ineligible_sorted,
    db_hashes_sha256,
):
    return hashlib.sha256(
        json.dumps(
            {
                "v": 2,
                "workspace_id": data.get("id"),
                "project": data.get("project"),
                "container_project": box.container_project(data),
                "opencode_version": data.get("opencode_version"),
                "disk_state_sha256": disk_state_sha256,
                "schema_sha256": schema_sha256,
                "inventory_sids_sha256": inventory_sids_sha256,
                "ineligible": ineligible_sorted,
                "db_hashes_sha256": db_hashes_sha256,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _inventory_sids_sha256(sids):
    return hashlib.sha256(
        json.dumps(sorted(sids), separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _eligible_db_snapshot_stamp(box, data, state, inventory_sids):
    """Return validated whole-DB disk-state stamp when safe to short-circuit a zero-write DB."""
    if not inventory_sids or any(not valid_session_id(sid) for sid in inventory_sids):
        return None
    stamp = state.get("db_snapshot_stamp")
    db_hashes = state.get("db_hashes")
    if (
        not isinstance(stamp, dict)
        or set(stamp) != {"disk_state_sha256", "schema_sha256", "ctx", "ineligible"}
        or not _valid_sha256(stamp.get("disk_state_sha256"))
        or not _valid_sha256(stamp.get("schema_sha256"))
        or not _valid_sha256(stamp.get("ctx"))
        or not isinstance(stamp.get("ineligible"), list)
        or not isinstance(db_hashes, dict)
    ):
        return None
    inv_set = set(inventory_sids)
    inelig = set()
    for sid in stamp["ineligible"]:
        if not valid_session_id(sid) or sid not in inv_set:
            return None
        inelig.add(sid)
    inelig_sorted = sorted(inelig)
    if stamp["ineligible"] != inelig_sorted:
        return None
    hashes_commit = _db_hashes_commitment(db_hashes, inventory_sids, inelig)
    if hashes_commit is None:
        return None
    expected_ctx = box._db_snapshot_stamp_context(
        data,
        stamp["disk_state_sha256"],
        stamp["schema_sha256"],
        _inventory_sids_sha256(inventory_sids),
        inelig_sorted,
        hashes_commit,
    )
    if stamp["ctx"] != expected_ctx:
        return None
    return {
        "disk_state_sha256": stamp["disk_state_sha256"],
        "schema_sha256": stamp["schema_sha256"],
        "ineligible": frozenset(inelig),
    }


def _db_hash_candidate(state, ident, archives, inventory_by_sid):
    checkpoint = state.get("synced", {}).get(ident)
    host_id = state.get("host_sessions", {}).get(ident)
    db_hashes = state.get("db_hashes")
    entry = db_hashes.get(ident) if isinstance(db_hashes, dict) else None
    inv_sha = (
        inventory_by_sid.get(ident) if isinstance(inventory_by_sid, dict) else None
    )
    if (
        not _valid_sha256(checkpoint)
        or not valid_session_id(host_id)
        or not _valid_sha256(inv_sha)
        or not _valid_db_hash_entry(entry)
    ):
        return None
    return (host_id, checkpoint, inv_sha, entry, archives / (host_id + ".json"))


def _record_mutated_direct_archive_failure(
    box, path, state, ident, archive_id, *, recovery_fenced
):
    """Durably record host ownership and clear stale checkpoints after mutated write failure."""
    if not isinstance(state, dict) or ident is None:
        return
    mark_archive_unverified(state, ident, archive_id)
    with contextlib.suppress(
        OSError,
        history_recovery.RecoveryError,
        workspace_control.ControlError,
    ):
        with history_recovery.admit() if recovery_fenced else contextlib.nullcontext():
            box.atomic_json(box.session_file(path), state)


def mark_archive_unverified(state, ident, archive_id):
    """Remember host ownership but invalidate checkpoints after a mutated write."""
    state.setdefault("host_sessions", {})[ident] = archive_id
    for key in ("synced", "export_digests", "db_hashes"):
        if isinstance(state.get(key), dict):
            state[key].pop(ident, None)
    state.pop("db_snapshot_stamp", None)


def _archive_matches_checkpoint(path, checkpoint, size):
    """Verify the owned file against the already encoded fresh archive."""

    def identity(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_uid,
            info.st_mode,
            info.st_nlink,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    try:
        before = path.lstat()
        if (
            not stat.S_ISREG(before.st_mode)
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_uid != os.geteuid()
            or before.st_nlink != 1
            or before.st_size != size
        ):
            return False
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            original = identity(before)
            if identity(os.fstat(stream.fileno())) != original:
                return False
            existing, remaining = hashlib.sha256(), size
            while remaining:
                chunk = stream.read(min(remaining, 65536))
                if not chunk:
                    return False
                existing.update(chunk)
                remaining -= len(chunk)
            return (
                not stream.read(1)
                and existing.hexdigest() == checkpoint
                and identity(os.fstat(stream.fileno())) == original
                and identity(path.lstat()) == original
            )
    except OSError:
        return False


class ArchiveEncoding(NamedTuple):
    digest: str
    size: int
    chunks: tuple[bytes, ...] | None


def measure_archive(chunks, buffer_limit):
    """Measure the canonical archive, retaining only a bounded encoding."""
    digest = hashlib.sha256()
    size = 0
    buffered = []
    for chunk in chunks:
        digest.update(chunk)
        size += len(chunk)
        if size > buffer_limit:
            buffered = None
        if buffered is not None:
            buffered.append(chunk)
    return ArchiveEncoding(
        digest.hexdigest(), size, tuple(buffered) if buffered is not None else None
    )


def _write_history_archive(
    box,
    path,
    archived,
    checkpoint,
    *,
    before_replace=None,
    publish_gate=None,
    encoding=None,
):
    """Return the digest without replacing a verified unchanged private copy."""
    if encoding is not None and encoding.chunks is not None:
        if encoding.digest == checkpoint and box._archive_matches_checkpoint(
            path, encoding.digest, encoding.size
        ):
            return encoding.digest
        if before_replace is not None:
            before_replace()
        with box._atomic_json_file(path, binary=True, publish_gate=publish_gate) as out:
            out.writelines(encoding.chunks)
        return encoding.digest
    if not isinstance(checkpoint, str) and publish_gate is None:
        return box.atomic_json(path, archived, checksum=True)
    target = Path(path)
    digest, size, buffered = hashlib.sha256(), 0, []
    tmp = None
    stream = None
    try:
        for chunk in box._json_byte_chunks(archived):
            digest.update(chunk)
            size += len(chunk)
            if stream is not None:
                stream.write(chunk)
            elif size > box._HISTORY_ARCHIVE_BUFFER:
                # Spill large archives directly to a private staging file so we
                # never pay a second full encode pass while keeping RAM bounded.
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                candidate = target.with_name(
                    target.name + "." + uuid.uuid4().hex + ".tmp"
                )
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                )
                tmp = candidate
                try:
                    os.fchmod(fd, 0o600)
                    stream = os.fdopen(fd, "wb", buffering=1024 * 1024)
                except BaseException:
                    os.close(fd)
                    raise
                stream.writelines(buffered)
                buffered = None
                stream.write(chunk)
            else:
                buffered.append(chunk)
        if stream is not None:
            stream.close()
            stream = None
        verified = digest.hexdigest()
        if verified == checkpoint and box._archive_matches_checkpoint(
            target, verified, size
        ):
            return verified
        if before_replace is not None:
            before_replace()
        if tmp is not None:
            if publish_gate is None:
                tmp.replace(target)
            else:
                with publish_gate():
                    tmp.replace(target)
            tmp = None
            return verified
        with box._atomic_json_file(
            target, binary=True, publish_gate=publish_gate
        ) as out:
            out.writelines(buffered)
        return verified
    finally:
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()
        if tmp is not None:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)


@contextlib.contextmanager
def archive_checks(keys, matcher):
    """Schedule read-only file checks alongside a source DB snapshot."""

    def check(key):
        return bool(matcher(*key)), time.monotonic()

    futures = {}
    with ThreadPoolExecutor(
        max_workers=min(8, max(1, os.cpu_count() or 4), len(keys)),
        thread_name_prefix="oc-box-archive-check",
    ) as pool:
        try:
            for key in keys:
                futures[key] = pool.submit(check, key)
            yield futures
        finally:
            for future in futures.values():
                future.cancel()


def archive_check_results(futures, started):
    results = {}
    finished = started
    for key, future in futures.items():
        try:
            results[key], ended = future.result()
            finished = max(finished, ended)
        except Exception:
            results[key] = False
    return results, finished - started
