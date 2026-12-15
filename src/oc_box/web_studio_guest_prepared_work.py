"""Bounded no-write startup evidence from the original prepared SQLite files."""

from contextlib import closing
import hashlib
import os
import re
import secrets
import sqlite3
import stat
import struct
import sys
from time import monotonic

if __package__:
    from . import web_studio_guest_live_history as history
    from . import web_studio_guest_prepared_profile as prepared
else:
    import web_studio_guest_live_history as history
    import web_studio_guest_prepared_profile as prepared


_LIMIT = prepared._SQLITE_LIMIT
_INDEX_PAGE = 32768
_INDEX_HEADER = 136
_SQLITE_VERSION = 3007000
_MASK = 2**32 - 1
_require = prepared._require


def _read(fd, expected, limit, deadline):
    raw = bytearray()
    for part in prepared._sqlite_chunks(fd, expected, limit, deadline):
        raw.extend(part)
    return raw


def _u(raw, byteorder="big"):
    return int.from_bytes(raw, byteorder)


def _checksum(raw, order, state=(0, 0)):
    a, b = state
    for left, right in struct.iter_unpack(order + "II", raw):
        a = (a + left + b) & _MASK
        b = (b + right + a) & _MASK
    return a, b


def _page_size(raw):
    _require(len(raw) >= 100 and raw[:16] == b"SQLite format 3\0")
    size = _u(raw[16:18])
    size = 65536 if size == 1 else size
    _require(512 <= size <= 65536 and size & (size - 1) == 0)
    return size


def _index(shm, pages, frame_pages, salts, checksum, endian, page_size, deadline):
    """Match both native wal-index headers and the full applicable hash map."""
    host = sys.byteorder
    order = "<" if host == "little" else ">"
    _require(_INDEX_PAGE <= len(shm) and len(shm) % _INDEX_PAGE == 0)
    head = shm[:48]
    # A missing WAL is checked independently. Truncated WAL with an
    # initialized index can only use main if the index has reset to frame 0.
    if not frame_pages and not any(shm[:96]):
        return
    _require(
        head == shm[48:96]
        and _u(head[:4], host) == _SQLITE_VERSION
        and head[12] == 1
        and _u(head[16:20], host) == len(frame_pages)
        and _checksum(head[:40], order) == struct.unpack(order + "II", head[40:48])
    )
    if not frame_pages:
        return
    _require(
        head[13] == endian
        and _u(head[14:16], host) == (1 if page_size == 65536 else page_size)
        and _u(head[20:24], host) == pages
        and struct.unpack(order + "II", head[24:32]) == checksum
        and head[32:40] == salts
        and _u(shm[96:100], host) <= len(frame_pages)
    )
    pos = 0
    block = 0
    while pos < len(frame_pages):
        prepared._budget(deadline)
        offset = _INDEX_HEADER if block == 0 else 0
        base = block * _INDEX_PAGE
        _require(base + _INDEX_PAGE <= len(shm))
        chunk = frame_pages[pos : pos + 4096 - offset // 4]
        start = base + offset
        _require(
            shm[start : start + len(chunk) * 4]
            == struct.pack(order + f"{len(chunk)}I", *chunk)
        )
        slots = [0] * 8192
        for index, pgno in enumerate(chunk, 1):
            if index % 64 == 0:
                prepared._budget(deadline)
            slot = (pgno * 383) & 8191
            while slots[slot]:
                slot = (slot + 1) & 8191
            slots[slot] = index
        _require(
            shm[base + 16384 : base + _INDEX_PAGE]
            == struct.pack(order + "8192H", *slots)
        )
        block += 1
        pos += len(chunk)


def _committed(main, wal, shm, deadline):
    """Replay only an exact, complete committed generation into private memory."""
    size = _page_size(main)
    _require(len(main) % size == 0 and main[18:20] == b"\x02\x02")
    if not wal:
        if shm is not None:
            _index(shm, 0, [], b"", (), 0, size, deadline)
    else:
        stride = 24 + size
        _require(
            shm is not None
            and len(wal) >= 32 + stride
            and (len(wal) - 32) % stride == 0
        )
        magic = _u(wal[:4])
        _require(
            magic in (0x377F0682, 0x377F0683)
            and _u(wal[4:8]) == _SQLITE_VERSION
            and _u(wal[8:12]) == size
        )
        order = ">" if magic & 1 else "<"
        state = _checksum(wal[:24], order)
        _require(state == struct.unpack(">II", wal[24:32]))
        salts = wal[16:24]
        page_numbers = []
        latest = {}
        pages = 0
        for offset in range(32, len(wal), stride):
            prepared._budget(deadline)
            frame = wal[offset : offset + 24]
            start = offset + 24
            pgno, pages = struct.unpack(">II", frame[:8])
            _require(
                0 < pgno <= _LIMIT // size
                and pages <= _LIMIT // size
                and frame[8:16] == salts
            )
            state = _checksum(
                memoryview(wal)[start : start + size],
                order,
                _checksum(frame[:8], order, state),
            )
            _require(state == struct.unpack(">II", frame[16:24]))
            page_numbers.append(pgno)
            latest[pgno] = start
        # A stale generation, torn/trailing record, or uncommitted frame
        # never licenses inspection of the pre-WAL database instead.
        _require(pages > 0)
        _index(shm, pages, page_numbers, salts, state, magic & 1, size, deadline)
        old_pages = len(main) // size
        _require(all(pgno in latest for pgno in range(old_pages + 1, pages + 1)))
        if pages > old_pages:
            main.extend(bytes((pages - old_pages) * size))
        del main[pages * size :]
        for pgno, start in latest.items():
            prepared._budget(deadline)
            if pgno <= pages:
                pos = (pgno - 1) * size
                main[pos : pos + size] = memoryview(wal)[start : start + size]
    _require(
        _page_size(main) == size
        and main[18:20] == b"\x02\x02"
        and _u(main[28:32]) * size == len(main)
        and main[24:28] == main[92:96]
    )
    # deserialize has no WAL VFS. Only the already materialized in-memory
    # image changes its open mode; the source fds are never passed to SQLite.
    main[18:20] = b"\x01\x01"
    return main


def _verified_shm():
    """Return an open O_DIRECTORY fd for /dev/shm only when verified tmpfs."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/dev/shm", flags)
    try:
        info = os.fstat(fd)
        if not (
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == 0
            and bool(info.st_mode & stat.S_ISVTX)
        ):
            raise AttributeError("verified tmpfs unavailable")
        with open(f"/proc/self/fdinfo/{fd}", "rb") as handle:
            matches = re.findall(rb"^mnt_id:\t([0-9]+)$", handle.read(4097), re.M)
        with open("/proc/self/mountinfo", "rb") as handle:
            raw = handle.read(256 * 1024 + 1)
        if len(matches) != 1 or len(raw) > 256 * 1024:
            raise AttributeError("verified tmpfs unavailable")
        rows = [
            line.split()
            for line in raw.splitlines()
            if line.startswith(matches[0] + b" ")
        ]
        if (
            len(rows) != 1
            or b"-" not in rows[0]
            or rows[0][rows[0].index(b"-") + 1] != b"tmpfs"
        ):
            raise AttributeError("verified tmpfs unavailable")
        return fd
    except Exception:
        os.close(fd)
        raise


def _deserialize_memory(db, image, *, pre_pragmas=False):
    """Load raw SQLite bytes into an in-memory connection (3.11+ native, 3.10 RAM-only tmpfs)."""
    raw = bytes(image)
    if hasattr(db, "deserialize"):
        if pre_pragmas:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
        db.deserialize(raw)
        if not pre_pragmas:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
        return
    if len(raw) < 100 or not raw.startswith(b"SQLite format 3\x00"):
        raise sqlite3.DatabaseError("file is not a database")
    shm_fd = _verified_shm()
    stage_dir = f"ocb-sq-{os.getpid()}-{secrets.token_hex(8)}"
    stage_fd = None
    created_file = False
    try:
        os.mkdir(stage_dir, 0o700, dir_fd=shm_fd)
        stage_fd = os.open(
            stage_dir,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=shm_fd,
        )
        file_fd = os.open(
            "image.db",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=stage_fd,
        )
        created_file = True
        try:
            view = memoryview(raw)
            written = 0
            while written < len(view):
                step = os.write(file_fd, view[written:])
                if step <= 0:
                    raise OSError("short write")
                written += step
        finally:
            os.close(file_fd)
        uri = f"file:/dev/shm/{stage_dir}/image.db?mode=ro&immutable=1&nofollow=1"
        with closing(sqlite3.connect(uri, uri=True, timeout=0)) as ro:
            ro.backup(db)
    finally:
        if stage_fd is not None:
            if created_file:
                try:
                    os.unlink("image.db", dir_fd=stage_fd)
                except FileNotFoundError:
                    pass
            os.close(stage_fd)
        try:
            os.rmdir(stage_dir, dir_fd=shm_fd)
        except OSError:
            pass
        os.close(shm_fd)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA temp_store=MEMORY")


def prove(pins, deadline, *, capture=False):
    """Require the audited stock quiet state, not permission for other work."""
    try:
        pins.check(deadline)
        for legacy in (
            "opencode.db",
            "opencode.db-wal",
            "opencode.db-shm",
            "opencode.db-journal",
        ):
            try:
                os.stat(legacy, dir_fd=pins.store, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise prepared.PreparedProfileError()  # No implicit V1 migration.
        files = tuple(
            None if fd is None else _read(fd, stamp, limit, deadline)
            for fd, stamp, limit in zip(
                pins.sqlite,
                pins.evidence.sqlite_stamps,
                prepared._SQLITE_LIMITS,
                strict=True,
            )
        )
        snapshot = None
        if capture:
            # _committed mutates the main image for scratch SQLite. Hash the
            # original raw files before that transformation.
            digests = tuple(
                None if raw is None else hashlib.sha256(raw).digest() for raw in files
            )
            snapshot = prepared._SQLiteContent(pins, digests)
        image = _committed(*files, deadline)
        del files  # The scratch audit needs only the committed main image.
        with closing(sqlite3.connect(":memory:")) as db:
            db.set_progress_handler(lambda: int(monotonic() >= deadline), 1000)
            _deserialize_memory(db, image)
            _require(db.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",))
            history._durable_quiet(db)
        pins.check(deadline)
        return snapshot
    except (OSError, sqlite3.Error, ValueError, AttributeError, OverflowError):
        raise prepared.PreparedProfileError() from None
