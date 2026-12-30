import base64, hashlib, http.client, json, math, os, re, select, socket, stat, sys, time
from urllib.parse import quote, urlparse

PROTOCOL = "oc-box.live-history/1"
MAX_CONTROL = 65536
MAX_ACTIVITY_PAYLOAD = 256 * 1024
MAX_SESSIONS_PAYLOAD = 16 * 1024 * 1024
MAX_DB_HASHES_PAYLOAD = 16 * 1024 * 1024
MAX_EXPORT_PAYLOAD = 512 * 1024 * 1024
MAX_PAYLOAD = MAX_EXPORT_PAYLOAD
MAX_ACTION = 180.0
QUIET_WIRE_LIMIT = 16 * 1024 * 1024
KEEPALIVE_IDLE_MAX = 3.5
PART_PARALLEL_MIN_SPAN = 10000
# Multi-threaded row hashing only wins on free-threaded Python; under the GIL,
# HASHLIB_GIL_MINSIZE=2048 causes 4 threads to contend and run slower than 1.
PART_PARALLEL_ENABLED = not getattr(sys, "_is_gil_enabled", lambda: True)()

TMPFS_MAGIC = 0x01021994
PROC_SUPER_MAGIC = 0x9FA0
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
STATUS_STATES = frozenset(("starting", "syncing", "synced", "paused", "deferred", "error"))
STATUS_REASONS = frozenset(("active", "host-service", "lock-busy", "quit-sync", "error"))
STATUS_FIELDS = frozenset(("version", "state", "reason", "synced", "total", "pending", "busy", "percent", "updated_at"))
STATUS_MAX_COUNT = 99999
STATUS_MAX_BYTES = 4096
STATUS_FILE = "status.json"

ENDPOINT = "Invalid private OpenCode 2.x endpoint."
NOT_READY = "Private OpenCode 2.x server did not become ready."
INVENTORY = "Invalid OpenCode 2.x session inventory."
INVENTORY_ENTRY = "Invalid OpenCode 2.x session inventory entry."
INVENTORY_INCONSISTENT = "Inconsistent OpenCode 2.x session inventory."
INVENTORY_CURSOR = "Invalid OpenCode 2.x session inventory cursor."
HISTORY = "Invalid OpenCode 2.x projected history."
HISTORY_MESSAGE = "Invalid OpenCode 2.x projected message."
HISTORY_INCONSISTENT = "Inconsistent OpenCode 2.x projected history."
HISTORY_CURSOR = "Invalid OpenCode 2.x projected history cursor."
EXPORT = "Invalid OpenCode 2.x history export."
ACTIVITY = "Invalid OpenCode 2.x activity response."
HISTORY_TRANSPORT = "Private OpenCode 2.x history source connection was interrupted."
UNSETTLED = "OpenCode 2.x history is unsettled; retry sync after completion."
CHANGED = "OpenCode 2.x history changed or omitted messages; retry sync."
WORKER = "OpenCode 2.x history worker failed."
OVERSIZED = "OpenCode 2.x session export exceeds oc-box's size limit."
PENDING = frozenset((UNSETTLED, CHANGED))
INTERRUPTED = "ocBoxInterrupted"


class FixedError(ValueError):
    def __init__(self, message, pending_reason=None):
        super().__init__(message)
        self.pending_reason = pending_reason


class _HTTPStatus(Exception):
    def __init__(self, code):
        self.code = code


def _remaining(deadline, maximum=MAX_ACTION):
    if deadline is None:
        return maximum
    left = deadline - time.monotonic()
    if not math.isfinite(left) or left <= 0:
        raise FixedError(NOT_READY)
    return min(maximum, left)


def _read_quiet_wire(body):
    if not body or len(body) > QUIET_WIRE_LIMIT or not body.startswith(b'{"data":'):
        return (json.loads(body) if body else None), b""
    try:
        text = body.decode("utf-8")
    except UnicodeError:
        return json.loads(body), b""
    dup = False

    def pairs(items):
        nonlocal dup
        obj = dict(items)
        dup |= len(obj) != len(items)
        return obj

    val = json.loads(text, object_pairs_hook=pairs)
    if not isinstance(val, dict) or set(val) != {"data"}:
        return val, b""
    return val, b"" if dup else body


class _KeepAlive:
    def __init__(self, port, password, *, abort_fd=None, abort_check=None):
        self.port = port
        self.auth = "Basic " + base64.b64encode(("opencode:" + password).encode("utf-8")).decode("ascii")
        self.conn = None
        self.last_used = 0.0
        self.abort_fd = abort_fd
        self.abort_check = abort_check

    def close(self):
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None

    def _prepare(self, timeout):
        if self.conn is not None:
            sock = self.conn.sock
            stale = sock is None or (time.monotonic() - self.last_used >= KEEPALIVE_IDLE_MAX)
            if not stale:
                try:
                    stale = bool(select.select([sock], [], [], 0)[0])
                except OSError:
                    stale = True
            if stale:
                self.close()
        if self.conn is None:
            self.conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
            self.conn.connect()
            try:
                self.conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    def get(self, path, deadline, *, raw=False, with_bytes=False, activity=False):
        headers = {
            "Authorization": self.auth,
            "Content-Type": "application/json",
            "Connection": "keep-alive",
        }
        try:
            if self.abort_check is not None and self.abort_check():
                self.close()
                sys.exit(0)
            timeout = _remaining(deadline, 60.0)
            self._prepare(timeout)
            self.conn.sock.settimeout(_remaining(deadline, 60.0))
            self.conn.request("GET", path, headers=headers)
            if self.abort_fd is not None and self.abort_check is not None:
                while True:
                    if self.abort_check():
                        self.close()
                        sys.exit(0)
                    wait = min(0.25, _remaining(deadline, 60.0))
                    rlist, _, _ = select.select([self.conn.sock, self.abort_fd], [], [], wait)
                    if self.abort_fd in rlist and self.abort_check():
                        self.close()
                        sys.exit(0)
                    if self.conn.sock in rlist:
                        break
            self.conn.sock.settimeout(_remaining(deadline, 60.0))
            resp = self.conn.getresponse()
            if 300 <= resp.status < 400:
                self.close()
                raise FixedError(ENDPOINT)
            if resp.status >= 400:
                self.close()
                raise _HTTPStatus(resp.status)
            chunks = []
            while not resp.isclosed():
                if self.abort_check is not None and self.abort_check():
                    self.close()
                    sys.exit(0)
                self.conn.sock.settimeout(_remaining(deadline, 60.0))
                chunk = resp.read(65536)
                if not chunk:
                    if resp.length:
                        raise http.client.IncompleteRead(b"".join(chunks), resp.length)
                    break
                chunks.append(chunk)
            body = b"".join(chunks)
            self.last_used = time.monotonic()
            if resp.will_close or (resp.getheader("connection") or "").lower() == "close":
                self.close()
        except FixedError:
            self.close()
            raise
        except _HTTPStatus:
            raise
        except (TimeoutError, socket.timeout):
            self.close()
            if activity:
                raise
            raise FixedError(HISTORY_TRANSPORT) from None
        except (ConnectionError, http.client.HTTPException, OSError):
            self.close()
            if activity:
                raise ConnectionError("transport") from None
            raise FixedError(HISTORY_TRANSPORT) from None
        if raw:
            parsed, wire = _read_quiet_wire(body)
            return parsed, wire, body
        if with_bytes:
            return (json.loads(body) if body else None), body
        return json.loads(body) if body else None


def _session_inventory(client, directory, deadline):
    values = _session_pages(client, "directory=" + quote(directory, safe=""), deadline, directory)
    projects = client.get("/api/project", deadline)
    if not isinstance(projects, list) or not all(
        isinstance(project, dict)
        and isinstance(project.get("id"), str)
        and project["id"]
        and isinstance(project.get("canonical"), str)
        for project in projects
    ):
        raise FixedError(INVENTORY)
    here = {item.get("projectID") for item in values}
    seen = {item["id"] for item in values}
    for project in projects:
        # Some releases file every repository without commits under "global".
        if (
            project.get("vcs") != "git"
            or project["id"] == "global"
            or project["canonical"] != directory
            and project["id"] not in here
        ):
            continue
        for item in _session_pages(client, "project=" + quote(project["id"], safe=""), deadline):
            # A server that ignores the filter also returns other projects.
            if item["id"] not in seen and item["projectID"] == project["id"]:
                seen.add(item["id"])
                values.append(item)
    return values


def _session_pages(client, scope, deadline, directory=None):
    query = "/api/session?" + scope + "&order=asc&limit=100"
    values, ids, cursors = [], set(), set()
    cursor = None
    while True:
        page = client.get(query + ("&cursor=" + quote(cursor, safe="") if cursor else ""), deadline)
        if not isinstance(page, dict) or not isinstance(page.get("data"), list) or not isinstance(page.get("cursor"), dict):
            raise FixedError(INVENTORY)
        for item in page["data"]:
            if not isinstance(item, dict):
                raise FixedError(INVENTORY_ENTRY)
            ident = item.get("id")
            if (
                not isinstance(ident, str)
                or ident in ids
                or not isinstance(item.get("location"), dict)
                or directory is not None
                and item["location"].get("directory") != directory
                or not isinstance(item["location"].get("directory"), str)
                or directory is None
                and not isinstance(item.get("projectID"), str)
            ):
                raise FixedError(INVENTORY_INCONSISTENT)
            ids.add(ident)
            values.append(item)
        cursor = page["cursor"].get("next")
        if cursor is None:
            return values
        if not isinstance(cursor, str) or not cursor or cursor in cursors:
            raise FixedError(INVENTORY_CURSOR)
        cursors.add(cursor)


def _checked_export(
    client, ident, deadline, *, want_wire=False, if_not_match=None, check_eof=None,
    idle=False,
):
    route = "/api/session/" + quote(ident, safe="") + "/message?limit=100"
    expected, ids, cursors = [], set(), set()
    omitted, trailing = 0, False
    cursor = None
    while True:
        if check_eof is not None and check_eof():
            sys.exit(0)
        page = client.get(
            route + ("&cursor=" + quote(cursor, safe="") if cursor else "&order=asc"),
            deadline,
        )
        if not isinstance(page, dict) or not isinstance(page.get("data"), list) or not isinstance(page.get("cursor"), dict):
            raise FixedError(HISTORY)
        for msg in page["data"]:
            if not isinstance(msg, dict) or not isinstance(msg.get("id"), str):
                raise FixedError(HISTORY_MESSAGE)
            if msg["id"] in ids:
                raise FixedError(HISTORY_INCONSISTENT)
            kind = msg.get("type")
            running = kind in ("shell", "compaction") and msg.get("status") == "running"
            if running and not idle:
                raise FixedError(UNSETTLED, "running-shell" if kind == "shell" else "running-compaction")
            trailing = kind == "assistant" and msg.get("time", {}).get("completed") is None
            ids.add(msg["id"])
            if running or trailing:
                omitted += 1
            else:
                expected.append(msg)
        cursor = page["cursor"].get("next")
        if cursor is not None and (not isinstance(cursor, str) or not cursor):
            raise FixedError(HISTORY_CURSOR)
        if not page["data"] or cursor is None:
            break
        if cursor in cursors:
            raise FixedError(HISTORY_CURSOR)
        cursors.add(cursor)
    if trailing and not idle:
        raise FixedError(UNSETTLED, "assistant-tail")
    if check_eof is not None and check_eof():
        sys.exit(0)
    exp_path = "/api/experimental/session/" + quote(ident, safe="") + "/export"
    wire = b""
    used_raw = False
    if want_wire and if_not_match is None:
        resp, wire, raw_bytes = client.get(exp_path, deadline, raw=True)
        used_raw = True
    else:
        resp, raw_bytes = client.get(exp_path, deadline, with_bytes=True)
    if not isinstance(resp, dict) or not isinstance(resp.get("data"), dict):
        raise FixedError(EXPORT)
    exported = resp["data"]
    if exported.get("messages") != expected:
        raise FixedError(CHANGED, "source-changed")
    if omitted:
        if check_eof is not None and check_eof():
            sys.exit(0)
        act = client.get("/api/session/active", deadline)
        if not isinstance(act, dict) or not isinstance(act.get("data"), dict):
            raise FixedError(ACTIVITY)
        if ident in act["data"]:
            raise FixedError(UNSETTLED, "active-session")
    hasher = hashlib.sha256(f"v1:{omitted}:".encode("ascii"))
    hasher.update(raw_bytes)
    export_sha256 = hasher.hexdigest()
    if if_not_match is not None and export_sha256 == if_not_match:
        del raw_bytes
        return None, export_sha256, bool(omitted)
    if want_wire and not used_raw and not omitted:
        if raw_bytes and len(raw_bytes) <= QUIET_WIRE_LIMIT and raw_bytes.startswith(b'{"data":'):
            _, wire = _read_quiet_wire(raw_bytes)
    del raw_bytes
    if omitted:
        exported = {**exported, INTERRUPTED: {"assistant": omitted}}
        wire = b""
    if want_wire:
        if wire:
            return wire, export_sha256, bool(omitted)
        return json.dumps({"data": exported}, separators=(",", ":")).encode("utf-8"), export_sha256, bool(omitted)
    return json.dumps(exported, separators=(",", ":")).encode("utf-8"), export_sha256, bool(omitted)


def _db_session_hashes(db_path, deadline, directory=None, if_unchanged_disk_state=None):
    def _unavail(reason):
        return {"ok": True, "available": False, "reason": reason}

    if (
        if_unchanged_disk_state is not None
        and (
            not isinstance(if_unchanged_disk_state, str)
            or re.fullmatch(r"[0-9a-f]{64}", if_unchanged_disk_state) is None
        )
    ):
        return _unavail("data-invalid")

    if (
        not isinstance(db_path, str)
        or not db_path.startswith("/")
        or db_path.startswith("//")
        or db_path == "/"
        or len(db_path) > 4096
        or any(ch in db_path for ch in "\0\r\n")
        or os.path.normpath(db_path) != db_path
    ):
        return _unavail("invalid-path")
    if directory is not None and (
        not isinstance(directory, str)
        or not directory.startswith("/")
        or len(directory) > 4096
        or any(ch in directory for ch in "\0\r\n")
    ):
        return _unavail("invalid-path")
    try:
        import sqlite3
        import struct
    except Exception:
        return _unavail("sqlite-error")

    uid = os.geteuid()
    fd = None
    conn = None
    in_tx = False
    deadline_hit = False
    scan_deadline = None

    def _stat_tuple(info):
        return (
            True,
            info.st_dev,
            info.st_ino,
            info.st_uid,
            info.st_mode,
            info.st_nlink,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    def _stat_file(path, *, required=False, refuse_if_exists=False):
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return (None, "missing-db") if required else ((False,), None)
        except OSError:
            return None, "io-error"
        if refuse_if_exists:
            return None, "journal-present"
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1:
            return None, "unsafe-file"
        return _stat_tuple(info), None

    def _read_db_change_counter(pinned_fd, expected_db_stat):
        try:
            if _stat_tuple(os.fstat(pinned_fd)) != expected_db_stat:
                return None, "changed"
            if expected_db_stat[6] < 28:
                return None, "io-error"
            raw = os.pread(pinned_fd, 4, 24)
            if len(raw) != 4:
                return None, "io-error"
            if _stat_tuple(os.fstat(pinned_fd)) != expected_db_stat:
                return None, "changed"
            return raw, None
        except OSError:
            return None, "io-error"

    def _read_wal_header(wal_path, wal_stat):
        if not wal_stat[0]:
            return None, None
        wal_size = wal_stat[6]
        if wal_size == 0:
            return b"", None
        if wal_size < 32:
            return None, "io-error"
        wfd = None
        try:
            wfd = os.open(wal_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            if _stat_tuple(os.fstat(wfd))[:8] != wal_stat[:8]:
                return None, "changed"
            hdr = os.pread(wfd, 32, 0)
            if len(hdr) != 32:
                return None, "io-error"
            if _stat_tuple(os.fstat(wfd))[:8] != wal_stat[:8]:
                return None, "changed"
            return hdr, None
        except OSError:
            return None, "io-error"
        finally:
            if wfd is not None:
                try:
                    os.close(wfd)
                except OSError:
                    pass

    def _read_shm_header(shm_path, shm_stat):
        if not shm_stat[0] or shm_stat[6] == 0:
            return b"", None
        if shm_stat[6] < 96:
            return None, "io-error"
        sfd = None
        try:
            sfd = os.open(shm_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            if _stat_tuple(os.fstat(sfd))[:7] != shm_stat[:7]:
                return None, "changed"
            hdr = os.pread(sfd, 96, 0)
            if len(hdr) != 96:
                return None, "io-error"
            hdr2 = os.pread(sfd, 96, 0)
            if hdr2 != hdr:
                return None, "changed"
            if hdr[:48] != hdr[48:96]:
                return None, "changed"
            if _stat_tuple(os.fstat(sfd))[:7] != shm_stat[:7]:
                return None, "changed"
            return hdr[:48], None
        except OSError:
            return None, "io-error"
        finally:
            if sfd is not None:
                try:
                    os.close(sfd)
                except OSError:
                    pass

    def _capture_disk_state(pinned_fd, *, change_reason="pre-mid-mismatch"):
        db_st, err = _stat_file(db_path, required=True)
        if err is not None:
            return None, err
        jrn_st, err = _stat_file(db_path + "-journal", refuse_if_exists=True)
        if err is not None:
            return None, err
        wal_st, err = _stat_file(db_path + "-wal")
        if err is not None:
            return None, err
        shm_st, err = _stat_file(db_path + "-shm")
        if err is not None:
            return None, err
        chg, err = _read_db_change_counter(pinned_fd, db_st)
        if err is not None:
            return None, (change_reason if err == "changed" else err)
        wal_hdr, err = _read_wal_header(db_path + "-wal", wal_st)
        if err is not None:
            return None, (change_reason if err == "changed" else err)
        shm_hdr, err = _read_shm_header(db_path + "-shm", shm_st)
        if err is not None:
            return None, (change_reason if err == "changed" else err)
        return (db_st, wal_st, shm_st, jrn_st, chg, wal_hdr, shm_hdr), None

    def _pre_mid_compatible(pre_state, mid_state):
        # Opening or querying a WAL DB read-only can bump st_ctime_ns on -wal and
        # st_mtime_ns/st_ctime_ns on -shm when SQLite updates a reader's read-mark
        # slot. Require exact equality on db_path (all 9 fields), change counter,
        # WAL header, 48-byte -shm WAL-index header (copy 1 == copy 2), -journal
        # absence, -wal[:8] (including size and mtime_ns), and -shm[:7]
        # (identity/mode/size).
        if (
            pre_state[0] != mid_state[0]
            or pre_state[3] != mid_state[3]
            or pre_state[4] != mid_state[4]
            or pre_state[5] != mid_state[5]
            or pre_state[6] != mid_state[6]
        ):
            return False
        p_wal, m_wal = pre_state[1], mid_state[1]
        if p_wal[0] != m_wal[0] or (p_wal[0] and p_wal[:8] != m_wal[:8]):
            return False
        p_shm, m_shm = pre_state[2], mid_state[2]
        if p_shm[0] != m_shm[0] or (p_shm[0] and p_shm[:7] != m_shm[:7]):
            return False
        return True

    try:
        now = time.monotonic()
        if deadline is not None:
            left = deadline - now
            if left <= 0.05:
                return _unavail("deadline")
            scan_deadline = now + (left - 1.0 if left > 1.5 else max(0.05, left * 0.5))
        else:
            scan_deadline = now + 60.0

        pre_db, err = _stat_file(db_path, required=True)
        if err is not None:
            return _unavail(err)
        fd = os.open(db_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        fd_st = _stat_tuple(os.fstat(fd))
        if fd_st != pre_db:
            return _unavail("unsafe-file" if fd_st[:6] != pre_db[:6] else "pre-mid-mismatch")
        pre_state, err = _capture_disk_state(fd, change_reason="pre-mid-mismatch")
        if err is not None:
            return _unavail(err)
        if pre_state[0] != pre_db:
            return _unavail("pre-mid-mismatch")

        def _disk_state_digest(state_tuple, blobs_present):
            if blobs_present:
                return None
            db_s, wal_s, shm_s, _jrn_s, chg_b, wal_h, shm_h = state_tuple
            # Bind exact stable disk identity + change counters + WAL/SHM headers.
            # Exclude shm mtime_ns/ctime_ns and wal ctime_ns (read-only WAL opens
            # update reader read-mark slots without mutating DB content).
            fp = hashlib.sha256(b"oc-box-db-disk-v2\0")
            fp.update(db_path.encode("utf-8"))
            fp.update(b"\0")
            fp.update((directory or "").encode("utf-8"))
            fp.update(b"\0")
            fp.update(repr(db_s).encode("ascii"))
            fp.update(b"\0")
            fp.update(repr(wal_s[:8] if wal_s[0] else (False,)).encode("ascii"))
            fp.update(b"\0")
            fp.update(repr(shm_s[:7] if shm_s[0] else (False,)).encode("ascii"))
            fp.update(b"\0")
            fp.update(repr(chg_b).encode("ascii"))
            fp.update(b"\0")
            fp.update(repr(wal_h).encode("ascii"))
            fp.update(b"\0")
            fp.update(repr(shm_h).encode("ascii"))
            return fp.hexdigest()

        blobs_dir_pre = os.path.join(os.path.dirname(db_path), "blobs")
        blobs_pre_exists = os.path.lexists(blobs_dir_pre)
        pre_disk_sha = _disk_state_digest(pre_state, blobs_pre_exists)
        if (
            if_unchanged_disk_state is not None
            and pre_disk_sha is not None
            and pre_disk_sha == if_unchanged_disk_state
        ):
            recheck_state, err = _capture_disk_state(
                fd, change_reason="mid-post-mismatch"
            )
            if err is not None:
                return _unavail(err)
            blobs_recheck = os.path.lexists(blobs_dir_pre)
            if (
                not blobs_recheck
                and _pre_mid_compatible(pre_state, recheck_state)
                and recheck_state[6] == pre_state[6]
                and _disk_state_digest(recheck_state, False) == pre_disk_sha
            ):
                return {
                    "ok": True,
                    "available": True,
                    "disk_unchanged": True,
                    "disk_state_sha256": pre_disk_sha,
                }

        busy_ms = min(
            5000, max(100, int(max(0.0, scan_deadline - time.monotonic()) * 1000))
        )
        uri = "file:" + quote(db_path, safe="/") + "?mode=ro"
        conn = sqlite3.connect(
            uri, uri=True, timeout=busy_ms / 1000.0, isolation_level=None
        )

        def _progress():
            nonlocal deadline_hit
            if time.monotonic() > scan_deadline:
                deadline_hit = True
                return 1
            return 0

        conn.set_progress_handler(_progress, 10000)
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA query_only=ON")
        conn.execute(f"PRAGMA busy_timeout={busy_ms}")
        conn.execute("BEGIN")
        in_tx = True

        tracked = frozenset(
            ("session_v2", "session_message", "session_part", "blob_v2", "blob_ref", "blob_ref_v2", "session_inbox")
        )
        known_non_history = frozenset(
            (
                "account",
                "account_state",
                "artifact",
                "automation",
                "blob",
                "codemode_repl_blob",
                "codemode_repl_blob_ref",
                "codemode_repl_session",
                "control_account",
                "credential",
                "data_migration",
                "env_secret",
                "event",
                "event_sequence",
                "instruction_blob",
                "instruction_entry",
                "instruction_state",
                "job",
                "kv",
                "machine",
                "message",
                "migration",
                "part",
                "permission",
                "project",
                "project_directory",
                "schedule",
                "session",
                "session_asset",
                "session_context_epoch",
                "session_input",
                "session_search",
                "session_search_config",
                "session_search_content",
                "session_search_data",
                "session_search_docsize",
                "session_search_document",
                "session_search_idx",
                "session_share",
                "space",
                "todo",
                "tool_blob",
                "tool_state",
                "workspace",
                "worktree",
                "__drizzle_migrations",
            )
        )
        ident_re = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
        tracked_ref_re = re.compile(
            r"(?<![A-Za-z0-9_])(?:" + "|".join(sorted(tracked)) + r")(?![A-Za-z0-9_])",
            re.IGNORECASE,
        )
        # First SELECT actually acquires SQLite's BEGIN DEFERRED read snapshot.
        master_rows = conn.execute(
            "SELECT name, type, tbl_name, sql FROM main.sqlite_master "
            "WHERE type IN ('table', 'view', 'trigger') AND substr(name, 1, 7) != 'sqlite_' "
            "ORDER BY type, name"
        ).fetchall()

        mid_state, err = _capture_disk_state(fd, change_reason="pre-mid-mismatch")
        if err is not None:
            return _unavail(err)
        if not _pre_mid_compatible(pre_state, mid_state):
            return _unavail("pre-mid-mismatch")

        scoped_ddls = {}
        ddls = {}
        unknown_tables = []
        for name, kind, tbl_name, sql in master_rows:
            if not isinstance(name, str) or not isinstance(sql, str):
                return _unavail("schema-invalid")
            low = name.lower()
            norm_sql = " ".join(sql.split())
            if kind == "table":
                if low in tracked:
                    if (
                        low in ddls
                        or ident_re.fullmatch(name) is None
                        or re.match(r"CREATE\s+TABLE\s+", sql, re.IGNORECASE) is None
                    ):
                        return _unavail("schema-invalid")
                    ddls[low] = (name, norm_sql)
                    scoped_ddls[(kind, name)] = norm_sql
                elif low not in known_non_history:
                    unknown_tables.append((name, norm_sql))
            elif kind == "view":
                if low in tracked:
                    return _unavail("schema-invalid")
                if tracked_ref_re.search(sql) is not None:
                    scoped_ddls[(kind, name)] = norm_sql
            elif kind == "trigger":
                if (
                    (isinstance(tbl_name, str) and tbl_name.lower() in tracked)
                    or tracked_ref_re.search(sql) is not None
                ):
                    scoped_ddls[(kind, name)] = norm_sql
        if not {"session_v2", "session_message", "session_part"} <= set(ddls):
            return _unavail("schema-invalid")

        _history_link_cols = frozenset(
            (
                "session_id",
                "sessionid",
                "sid",
                "message_id",
                "messageid",
                "part_id",
                "partid",
                "blob_id",
                "blobid",
            )
        )
        for utbl, usql in unknown_tables:
            if tracked_ref_re.search(usql) is not None:
                return _unavail("schema-invalid")
            escaped_tbl = utbl.replace("'", "''")
            try:
                uxinfo = conn.execute(
                    f"PRAGMA main.table_xinfo('{escaped_tbl}')"
                ).fetchall()
            except sqlite3.OperationalError:
                if deadline_hit or time.monotonic() > scan_deadline:
                    return _unavail("deadline")
                return _unavail("schema-invalid")
            if not uxinfo:
                return _unavail("schema-invalid")
            for urow in uxinfo:
                if len(urow) < 2 or not isinstance(urow[1], str):
                    return _unavail("schema-invalid")
                if urow[1].lower() in _history_link_cols:
                    return _unavail("schema-invalid")

        table_cols = {}
        for low in sorted(ddls):
            actual_tbl = ddls[low][0]
            xinfo = conn.execute(f"PRAGMA main.table_xinfo('{actual_tbl}')").fetchall()
            if not xinfo:
                return _unavail("schema-invalid")
            cols = []
            for row in xinfo:
                if len(row) < 7 or row[6] != 0 or not isinstance(row[1], str):
                    return _unavail("schema-invalid")
                cols.append(row[1])
            table_cols[low] = cols

        if "id" not in table_cols["session_v2"]:
            return _unavail("schema-invalid")
        if directory is not None and "directory" not in table_cols["session_v2"]:
            return _unavail("schema-invalid")
        if not {"id", "session_id", "seq"} <= set(table_cols["session_message"]):
            return _unavail("schema-invalid")
        if not {"message_id", "session_id", "ordinal"} <= set(table_cols["session_part"]):
            return _unavail("schema-invalid")
        if "blob_ref_v2" in ddls and (
            set(table_cols["blob_ref_v2"]) != {"session_id", "message_id", "blob_id", "seq"}
            or not {"id", "session_id", "hash", "bytes"} <= set(table_cols.get("blob_v2", ()))
        ):
            return _unavail("schema-invalid")

        schema_h = hashlib.sha256(b"oc-box-db-schema-v2\0")
        for kind, tbl in sorted(scoped_ddls):
            schema_h.update(kind.encode("utf-8"))
            schema_h.update(b"\0")
            schema_h.update(tbl.encode("utf-8"))
            schema_h.update(b"\0")
            schema_h.update(scoped_ddls[(kind, tbl)].encode("utf-8"))
            schema_h.update(b"\0")
        schema_sha256 = schema_h.hexdigest()

        pack_I = struct.Struct("<I").pack
        pack_q = struct.Struct("<q").pack
        pack_d = struct.Struct("<d").pack
        pack_Q = struct.Struct("<Q").pack
        sid_re = re.compile(r"ses[A-Za-z0-9_-]{1,253}")

        class _TextBytes(bytes):
            __slots__ = ()

        def _hash_row(row):
            h = hashlib.sha256()
            h.update(pack_I(len(row)))
            for val in row:
                t = type(val)
                if val is None:
                    h.update(b"N")
                elif t is _TextBytes:
                    h.update(b"T")
                    h.update(pack_Q(len(val)))
                    h.update(val)
                elif t is int:
                    h.update(b"I")
                    h.update(pack_q(val))
                elif t is float:
                    h.update(b"F")
                    h.update(pack_d(val))
                elif t is str:
                    raw = val.encode("utf-8")
                    h.update(b"T")
                    h.update(pack_Q(len(raw)))
                    h.update(raw)
                elif t is bytes:
                    h.update(b"B")
                    h.update(pack_Q(len(val)))
                    h.update(val)
                else:
                    raise ValueError("type")
            return h.digest()

        def _has_leading_sid_index(tbl_name):
            esc_tbl = tbl_name.replace("'", "''")
            try:
                idxs = conn.execute(f"PRAGMA main.index_list('{esc_tbl}')").fetchall()
            except sqlite3.OperationalError:
                if deadline_hit or time.monotonic() > scan_deadline:
                    raise
                return False
            for idx_row in idxs:
                # index_list: (seq, name, unique, origin, partial)
                if len(idx_row) < 5 or idx_row[4] != 0 or not isinstance(idx_row[1], str):
                    continue
                esc_idx = idx_row[1].replace("'", "''")
                try:
                    # index_xinfo: (seqno, cid, name, desc, coll, key)
                    icols = conn.execute(
                        f"PRAGMA main.index_xinfo('{esc_idx}')"
                    ).fetchall()
                except sqlite3.OperationalError:
                    if deadline_hit or time.monotonic() > scan_deadline:
                        raise
                    continue
                if (
                    icols
                    and len(icols[0]) >= 6
                    and icols[0][0] == 0
                    and icols[0][2] == "session_id"
                    and icols[0][4] == "BINARY"
                    and icols[0][5] == 1
                ):
                    return True
            return False

        ineligible = set()

        if "session_inbox" in ddls:
            actual_opt = ddls["session_inbox"][0]
            sid_col = next(
                (col for col in table_cols["session_inbox"] if col.lower() == "session_id"),
                None,
            )
            if sid_col is not None and ident_re.fullmatch(sid_col) is not None:
                for (bsid,) in conn.execute(
                    f'SELECT "{sid_col}" FROM main."{actual_opt}"'
                ):
                    if isinstance(bsid, str) and sid_re.fullmatch(bsid) is not None:
                        ineligible.add(bsid)
                    else:
                        return _unavail("data-invalid")
            else:
                if (
                    conn.execute(
                        f'SELECT 1 FROM main."{actual_opt}" LIMIT 1'
                    ).fetchone()
                    is not None
                ):
                    return _unavail("data-invalid")

        # Sequential full-table scan 1: session_v2 (no ORDER BY).
        cur = conn.execute(f'SELECT * FROM main."{ddls["session_v2"][0]}"')
        s_cols = [d[0] for d in (cur.description or ())]
        if s_cols != table_cols["session_v2"]:
            return _unavail("schema-invalid")
        s_id_idx = s_cols.index("id")
        if directory is not None and "directory" not in s_cols:
            return _unavail("schema-invalid")
        s_dir_idx = s_cols.index("directory") if directory is not None else None
        s_parent_idx = None
        if directory is not None and "parent_id" in s_cols:
            s_parent_idx = s_cols.index("parent_id")
        s_project_idx = None
        projects = set()
        if (
            directory is not None
            and "project_id" in s_cols
            and {"id", "worktree", "vcs"}
            <= {row[1] for row in conn.execute("PRAGMA main.table_xinfo('project')")}
        ):
            s_project_idx = s_cols.index("project_id")
            projects = {
                row[0]
                for row in conn.execute(
                    "SELECT id FROM main.project WHERE vcs = 'git' AND id != 'global' "
                    "AND (worktree = ? OR id IN "
                    "(SELECT project_id FROM main.session_v2 WHERE directory = ?))",
                    (directory, directory),
                )
            }
        all_sids = set()
        session_rows = {}
        for row in cur:
            sid = row[s_id_idx]
            if not isinstance(sid, str) or sid_re.fullmatch(sid) is None or sid in all_sids:
                return _unavail("data-invalid")
            all_sids.add(sid)
            if s_parent_idx is not None and row[s_parent_idx] is not None:
                continue
            if (
                s_dir_idx is not None
                and row[s_dir_idx] != directory
                and (s_project_idx is None or row[s_project_idx] not in projects)
            ):
                continue
            session_rows[sid] = _hash_row(row)

        if time.monotonic() > scan_deadline:
            return _unavail("deadline")

        msg_hashes = {}
        part_hashes = {}
        blob_ref_hashes = {}
        blob_v2_hashes = {}
        msg_to_sid = {}
        msg_tbl = ddls["session_message"][0]
        part_tbl = ddls["session_part"][0]
        use_scoped_scan = (
            directory is not None
            and bool(session_rows)
            and len(session_rows) < len(all_sids)
            and _has_leading_sid_index(msg_tbl)
            and _has_leading_sid_index(part_tbl)
        )
        ws_msg_counts = {}
        ws_part_counts = {}

        def _as_str(val):
            t = type(val)
            if t is str:
                return val
            if t is _TextBytes:
                return val.decode("utf-8", errors="strict")
            return None

        if directory is None or session_rows:
            if use_scoped_scan:
                # Metadata-only validation across all messages (skips overflow data pages).
                for mid, msid, mseq in conn.execute(
                    f'SELECT "id", "session_id", "seq" FROM main."{msg_tbl}"'
                ):
                    if msid not in all_sids and (
                        not isinstance(msid, str) or sid_re.fullmatch(msid) is None
                    ):
                        return _unavail("data-invalid")
                    if not isinstance(mid, str) or not mid:
                        if msid in session_rows:
                            ineligible.add(msid)
                        continue
                    if mid in msg_to_sid:
                        return _unavail("data-invalid")
                    msg_to_sid[mid] = msid
                    if msid not in session_rows:
                        continue
                    if type(mseq) is not int:
                        ineligible.add(msid)
                        continue
                    if msid not in ineligible:
                        ws_msg_counts[msid] = ws_msg_counts.get(msid, 0) + 1
            else:
                # Sequential full-table scan 2: session_message (no ORDER BY).
                cur = conn.execute(f'SELECT * FROM main."{msg_tbl}"')
                m_cols = [d[0] for d in (cur.description or ())]
                if m_cols != table_cols["session_message"]:
                    return _unavail("schema-invalid")
                m_id_idx = m_cols.index("id")
                m_sid_idx = m_cols.index("session_id")
                m_seq_idx = m_cols.index("seq")
                for row in cur:
                    mid = row[m_id_idx]
                    msid = row[m_sid_idx]
                    mseq = row[m_seq_idx]
                    if msid not in all_sids and (
                        not isinstance(msid, str) or sid_re.fullmatch(msid) is None
                    ):
                        return _unavail("data-invalid")
                    if not isinstance(mid, str) or not mid:
                        if directory is None or msid in session_rows:
                            ineligible.add(msid)
                        continue
                    if mid in msg_to_sid:
                        return _unavail("data-invalid")
                    msg_to_sid[mid] = msid
                    if msid not in session_rows:
                        if directory is None and type(mseq) is not int:
                            ineligible.add(msid)
                        continue
                    if type(mseq) is not int:
                        ineligible.add(msid)
                        continue
                    if msid not in ineligible:
                        msg_hashes.setdefault(msid, []).append(
                            (mseq, mid, _hash_row(row))
                        )

            if time.monotonic() > scan_deadline:
                return _unavail("deadline")

        blob_ref_session_hashes = {}
        if "blob_ref" in ddls:
            actual_ref = ddls["blob_ref"][0]
            ref_cols = table_cols["blob_ref"]
            ref_sid_idx = next(
                (i for i, col in enumerate(ref_cols) if col.lower() == "session_id"),
                None,
            )
            ref_mid_idx = next(
                (i for i, col in enumerate(ref_cols) if col.lower() == "message_id"),
                None,
            )
            ref_hash_idx = next(
                (i for i, col in enumerate(ref_cols) if col.lower() == "hash"),
                None,
            )
            if ref_sid_idx is None:
                if (
                    conn.execute(
                        f'SELECT 1 FROM main."{actual_ref}" LIMIT 1'
                    ).fetchone()
                    is not None
                ):
                    return _unavail("data-invalid")
            elif directory is not None and not session_rows:
                ref_sid_col = ref_cols[ref_sid_idx]
                for (bsid,) in conn.execute(
                    f'SELECT "{ref_sid_col}" FROM main."{actual_ref}"'
                ):
                    if bsid not in all_sids and (
                        not isinstance(bsid, str) or sid_re.fullmatch(bsid) is None
                    ):
                        return _unavail("data-invalid")
            else:
                cur = conn.execute(f'SELECT * FROM main."{actual_ref}"')
                got_cols = [d[0] for d in (cur.description or ())]
                if got_cols != ref_cols:
                    return _unavail("schema-invalid")
                for row in cur:
                    bsid = row[ref_sid_idx]
                    if bsid not in all_sids and (
                        not isinstance(bsid, str) or sid_re.fullmatch(bsid) is None
                    ):
                        return _unavail("data-invalid")
                    if ref_mid_idx is not None:
                        bmid = row[ref_mid_idx]
                        expected_sid = (
                            msg_to_sid.get(bmid) if isinstance(bmid, str) else None
                        )
                        if (
                            directory is not None
                            and bsid not in session_rows
                            and (expected_sid is None or expected_sid not in session_rows)
                        ):
                            continue
                        if (
                            not isinstance(bmid, str)
                            or not bmid
                            or expected_sid is None
                            or bsid != expected_sid
                        ):
                            if directory is None or bsid in session_rows:
                                ineligible.add(bsid)
                            if expected_sid is not None and (
                                directory is None or expected_sid in session_rows
                            ):
                                ineligible.add(expected_sid)
                            continue
                    if bsid in session_rows and bsid not in ineligible:
                        blob_ref_hashes.setdefault(bsid, []).append(_hash_row(row))
                        if ref_hash_idx is not None and isinstance(row[ref_hash_idx], str):
                            blob_ref_session_hashes.setdefault(bsid, set()).add(row[ref_hash_idx])

            if time.monotonic() > scan_deadline:
                return _unavail("deadline")

        # Native export hydrates media through blob IDs, including blobs with
        # no owning session. Hash each reference and its verified blob for the
        # referring session, even when the blob has a different owner.
        referenced_sessions = {}
        if "blob_ref_v2" in ddls and session_rows:
            ref_table = ddls["blob_ref_v2"][0]
            for row in conn.execute(
                f'SELECT session_id, message_id, blob_id, seq FROM main."{ref_table}"'
            ):
                sid, mid, blob_id, seq = row
                message_session = msg_to_sid.get(mid) if isinstance(mid, str) else None
                if message_session != sid or sid not in all_sids:
                    ineligible.update({sid, message_session} & session_rows.keys())
                    continue
                if sid not in session_rows or sid in ineligible:
                    continue
                if not isinstance(blob_id, str) or not blob_id or type(seq) is not int or seq < 0:
                    ineligible.add(sid)
                    continue
                blob_ref_hashes.setdefault(sid, []).append(_hash_row(row))
                referenced_sessions.setdefault(blob_id, set()).add(sid)

        def _finalize_session_digest(sid, msgs, parts):
            s_digest = session_rows[sid]
            if msgs:
                msgs.sort(key=lambda item: (item[0], item[1]))
            if parts:
                parts.sort(key=lambda item: (item[0], item[1]))
                for idx in range(1, len(parts)):
                    if (
                        parts[idx][0] == parts[idx - 1][0]
                        and parts[idx][1] == parts[idx - 1][1]
                    ):
                        return None
            brefs = blob_ref_hashes.get(sid)
            if brefs:
                brefs = sorted(brefs)
            bv2s = blob_v2_hashes.get(sid)
            if bv2s:
                bv2s = sorted(bv2s)
            final = hashlib.sha256()
            final.update(f"v2:{schema_sha256}:{sid}:".encode("utf-8"))
            final.update(s_digest)
            final.update(pack_Q(len(msgs) if msgs else 0))
            if msgs:
                for _seq, _mid, digest in msgs:
                    final.update(digest)
            final.update(pack_Q(len(parts) if parts else 0))
            if parts:
                for _mid, _ord, digest in parts:
                    final.update(digest)
            final.update(pack_Q(len(brefs) if brefs else 0))
            if brefs:
                for digest in brefs:
                    final.update(digest)
            final.update(pack_Q(len(bv2s) if bv2s else 0))
            if bv2s:
                for digest in bv2s:
                    final.update(digest)
            return final.hexdigest()

        def _scan_blob_v2():
            if "blob_v2" not in ddls:
                return None
            actual_bv2 = ddls["blob_v2"][0]
            bv2_cols = table_cols["blob_v2"]
            bv2_id_idx = bv2_cols.index("id") if "blob_ref_v2" in ddls else None
            bv2_sid_idx = next(
                (i for i, col in enumerate(bv2_cols) if col.lower() == "session_id"),
                None,
            )
            bv2_hash_idx = next(
                (i for i, col in enumerate(bv2_cols) if col.lower() == "hash"),
                None,
            )
            bv2_bytes_idx = next(
                (i for i, col in enumerate(bv2_cols) if col.lower() == "bytes"),
                None,
            )
            bv2_owners_by_hash = {}
            blobs_dir = os.path.join(os.path.dirname(db_path), "blobs")
            blobs_exists = os.path.lexists(blobs_dir)
            blobs_fd = None
            if blobs_exists:
                try:
                    blobs_fd = os.open(
                        blobs_dir,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    )
                    bdst = os.fstat(blobs_fd)
                    if bdst.st_uid != uid:
                        os.close(blobs_fd)
                        blobs_fd = None
                except OSError:
                    blobs_fd = None
            try:
                if bv2_sid_idx is None:
                    if (
                        conn.execute(
                            f'SELECT 1 FROM main."{actual_bv2}" LIMIT 1'
                        ).fetchone()
                        is not None
                    ):
                        return "data-invalid"
                elif directory is not None and not session_rows:
                    bv2_sid_col = bv2_cols[bv2_sid_idx]
                    for (bsid,) in conn.execute(
                        f'SELECT "{bv2_sid_col}" FROM main."{actual_bv2}"'
                    ):
                        if bsid not in all_sids and (bsid is not None or bv2_id_idx is None):
                            if not isinstance(bsid, str) or sid_re.fullmatch(bsid) is None:
                                return "data-invalid"
                else:
                    cur = conn.execute(f'SELECT * FROM main."{actual_bv2}"')
                    got_cols = [d[0] for d in (cur.description or ())]
                    if got_cols != bv2_cols:
                        return "schema-invalid"
                    for row in cur:
                        bsid = row[bv2_sid_idx]
                        if bsid not in all_sids and (bsid is not None or bv2_id_idx is None):
                            if not isinstance(bsid, str) or sid_re.fullmatch(bsid) is None:
                                return "data-invalid"
                        bhash = (
                            row[bv2_hash_idx]
                            if bv2_hash_idx is not None and isinstance(row[bv2_hash_idx], str)
                            else None
                        )
                        if bhash is not None:
                            bv2_owners_by_hash.setdefault(bhash, set()).add(bsid)
                        dependents = (
                            referenced_sessions.pop(row[bv2_id_idx], set())
                            if bv2_id_idx is not None else set()
                        )
                        if dependents and (
                            not blobs_exists or bhash is None
                            or type(row[bv2_bytes_idx]) is not int or row[bv2_bytes_idx] < 0
                        ):
                            ineligible.update(dependents)
                        if bsid in session_rows:
                            dependents.add(bsid)
                        dependents.difference_update(ineligible)
                        if dependents:
                            if blobs_exists and bhash is not None:
                                if blobs_fd is None or re.fullmatch(r"[0-9a-f]{64}", bhash) is None:
                                    ineligible.update(dependents)
                                    continue
                                blob_ok = False
                                for sub in (None, bhash[:2]):
                                    sub_fd = None
                                    bfd = None
                                    try:
                                        parent_fd = blobs_fd
                                        if sub is not None:
                                            sub_fd = os.open(
                                                sub,
                                                os.O_RDONLY
                                                | os.O_DIRECTORY
                                                | os.O_NOFOLLOW
                                                | os.O_CLOEXEC,
                                                dir_fd=blobs_fd,
                                            )
                                            if os.fstat(sub_fd).st_uid != uid:
                                                continue
                                            parent_fd = sub_fd
                                        bfd = os.open(
                                            bhash,
                                            os.O_RDONLY
                                            | os.O_NOFOLLOW
                                            | os.O_NONBLOCK
                                            | os.O_CLOEXEC,
                                            dir_fd=parent_fd,
                                        )
                                        bst = os.fstat(bfd)
                                        if (
                                            stat.S_ISREG(bst.st_mode)
                                            and bst.st_uid == uid
                                            and bst.st_nlink == 1
                                            and (
                                                bv2_bytes_idx is None
                                                or type(row[bv2_bytes_idx]) is not int
                                                or bst.st_size == row[bv2_bytes_idx]
                                            )
                                        ):
                                            bh = hashlib.sha256()
                                            with os.fdopen(bfd, "rb") as bf:
                                                bfd = None
                                                while True:
                                                    if time.monotonic() > scan_deadline:
                                                        return "deadline"
                                                    blk = bf.read(65536)
                                                    if not blk:
                                                        break
                                                    bh.update(blk)
                                            if bh.hexdigest() == bhash:
                                                blob_ok = True
                                                break
                                    except OSError:
                                        pass
                                    finally:
                                        if bfd is not None:
                                            try:
                                                os.close(bfd)
                                            except OSError:
                                                pass
                                        if sub_fd is not None:
                                            try:
                                                os.close(sub_fd)
                                            except OSError:
                                                pass
                                if not blob_ok:
                                    ineligible.update(dependents)
                                    continue
                            digest = _hash_row(row)
                            for sid in dependents:
                                blob_v2_hashes.setdefault(sid, []).append(digest)
                    for missing in referenced_sessions.values():
                        ineligible.update(missing)
                    # Fail closed if a session's blob_ref points at a hash owned solely by
                    # another (or orphaned) session in blob_v2.
                    for rsid, rhashes in blob_ref_session_hashes.items():
                        if rsid in ineligible:
                            continue
                        for rh in rhashes:
                            owners = bv2_owners_by_hash.get(rh)
                            if owners is not None and rsid not in owners:
                                ineligible.add(rsid)
                                break
            finally:
                if blobs_fd is not None:
                    try:
                        os.close(blobs_fd)
                    except OSError:
                        pass
            if time.monotonic() > scan_deadline:
                return "deadline"
            return None

        blob_v2_scanned = False
        precomputed_hashes = None

        if directory is None or session_rows:
            if use_scoped_scan:
                # Covering-index validation across all parts (0 bytes of data read).
                for pmid, psid, pord in conn.execute(
                    f'SELECT "message_id", "session_id", "ordinal" FROM main."{part_tbl}"'
                ):
                    if psid not in all_sids and (
                        not isinstance(psid, str) or sid_re.fullmatch(psid) is None
                    ):
                        return _unavail("data-invalid")
                    expected_sid = msg_to_sid.get(pmid) if isinstance(pmid, str) else None
                    if (
                        psid not in session_rows
                        and (expected_sid is None or expected_sid not in session_rows)
                    ):
                        continue
                    if (
                        not isinstance(pmid, str)
                        or not pmid
                        or type(pord) is not int
                        or expected_sid is None
                        or psid != expected_sid
                    ):
                        if psid in session_rows:
                            ineligible.add(psid)
                        if expected_sid is not None and expected_sid in session_rows:
                            ineligible.add(expected_sid)
                        continue
                    if psid in session_rows and psid not in ineligible:
                        ws_part_counts[psid] = ws_part_counts.get(psid, 0) + 1

                if time.monotonic() > scan_deadline:
                    return _unavail("deadline")

                # Finalize blob_v2 before closing parent conn / spawning scoped workers so
                # ineligible blob sessions are skipped and forked workers can emit final
                # per-session digests directly without passing raw row hashes over pipes.
                bv2_err = _scan_blob_v2()
                if bv2_err is not None:
                    return _unavail(bv2_err)
                blob_v2_scanned = True

                # Balanced workspace-scoped _TextBytes scan of eligible sessions only.
                target_sids = sorted(
                    (sid for sid in session_rows if sid not in ineligible),
                    key=lambda sid: (
                        ws_msg_counts.get(sid, 0) + ws_part_counts.get(sid, 0)
                    ),
                    reverse=True,
                )
                if target_sids:
                    import concurrent.futures
                    import signal
                    import threading

                    def _bucket_sids(n_w):
                        buckets = [[[], 0] for _ in range(n_w)]
                        for sid in target_sids:
                            slot = min(buckets, key=lambda b: b[1])
                            slot[0].append(sid)
                            slot[1] += (
                                ws_msg_counts.get(sid, 0)
                                + ws_part_counts.get(sid, 0)
                                + 1
                            )
                        return [b[0] for b in buckets if b[0]]

                    abort_scan = threading.Event()
                    m_exp_cols = table_cols["session_message"]
                    m_id_idx = m_exp_cols.index("id")
                    m_sid_idx = m_exp_cols.index("session_id")
                    m_seq_idx = m_exp_cols.index("seq")
                    p_exp_cols = table_cols["session_part"]
                    p_mid_idx = p_exp_cols.index("message_id")
                    p_sid_idx = p_exp_cols.index("session_id")
                    p_ord_idx = p_exp_cols.index("ordinal")

                    def _scan_scoped_bucket(sids):
                        if abort_scan.is_set():
                            return "aborted", None, None
                        if time.monotonic() > scan_deadline:
                            abort_scan.set()
                            return "deadline", None, None
                        wconn = None
                        w_in_tx = False
                        w_deadline_hit = False
                        l_msgs = {}
                        l_parts = {}
                        try:
                            w_busy_ms = min(
                                5000,
                                max(
                                    100,
                                    int(max(0.0, scan_deadline - time.monotonic()) * 1000),
                                ),
                            )
                            wconn = sqlite3.connect(
                                uri,
                                uri=True,
                                timeout=w_busy_ms / 1000.0,
                                isolation_level=None,
                            )
                            wconn.text_factory = _TextBytes

                            def _w_progress():
                                nonlocal w_deadline_hit
                                if abort_scan.is_set():
                                    return 1
                                if time.monotonic() > scan_deadline:
                                    w_deadline_hit = True
                                    abort_scan.set()
                                    return 1
                                return 0

                            wconn.set_progress_handler(_w_progress, 10000)
                            wconn.execute("PRAGMA trusted_schema=OFF")
                            wconn.execute("PRAGMA query_only=ON")
                            wconn.execute(f"PRAGMA busy_timeout={w_busy_ms}")
                            wconn.execute("BEGIN")
                            w_in_tx = True
                            for off in range(0, len(sids), 200):
                                if abort_scan.is_set():
                                    return "aborted", None, None
                                if time.monotonic() > scan_deadline:
                                    abort_scan.set()
                                    return "deadline", None, None
                                batch = sids[off : off + 200]
                                batch_set = frozenset(batch)
                                ph = ",".join("?" * len(batch))
                                mcur = wconn.execute(
                                    f'SELECT * FROM main."{msg_tbl}" '
                                    f'WHERE "session_id" COLLATE BINARY IN ({ph})',
                                    batch,
                                )
                                if [d[0] for d in (mcur.description or ())] != m_exp_cols:
                                    abort_scan.set()
                                    return "schema-invalid", None, None
                                for row in mcur:
                                    mid = _as_str(row[m_id_idx])
                                    msid = _as_str(row[m_sid_idx])
                                    mseq = row[m_seq_idx]
                                    if (
                                        not isinstance(mid, str)
                                        or not mid
                                        or not isinstance(msid, str)
                                        or msid not in batch_set
                                        or type(mseq) is not int
                                        or msg_to_sid.get(mid) != msid
                                    ):
                                        abort_scan.set()
                                        return "pre-mid-mismatch", None, None
                                    l_msgs.setdefault(msid, []).append(
                                        (mseq, mid, _hash_row(row))
                                    )
                                pcur = wconn.execute(
                                    f'SELECT * FROM main."{part_tbl}" '
                                    f'WHERE "session_id" COLLATE BINARY IN ({ph})',
                                    batch,
                                )
                                if [d[0] for d in (pcur.description or ())] != p_exp_cols:
                                    abort_scan.set()
                                    return "schema-invalid", None, None
                                for row in pcur:
                                    pmid = _as_str(row[p_mid_idx])
                                    psid = _as_str(row[p_sid_idx])
                                    pord = row[p_ord_idx]
                                    if (
                                        not isinstance(pmid, str)
                                        or not pmid
                                        or not isinstance(psid, str)
                                        or psid not in batch_set
                                        or type(pord) is not int
                                        or msg_to_sid.get(pmid) != psid
                                    ):
                                        abort_scan.set()
                                        return "pre-mid-mismatch", None, None
                                    l_parts.setdefault(psid, []).append(
                                        (pmid, pord, _hash_row(row))
                                    )
                            return None, l_msgs, l_parts
                        except sqlite3.Error:
                            if w_deadline_hit or time.monotonic() > scan_deadline:
                                abort_scan.set()
                                return "deadline", None, None
                            if abort_scan.is_set():
                                return "aborted", None, None
                            abort_scan.set()
                            return "sqlite-error", None, None
                        except (UnicodeDecodeError, ValueError):
                            abort_scan.set()
                            return "data-invalid", None, None
                        except OSError:
                            abort_scan.set()
                            return "io-error", None, None
                        except Exception:
                            abort_scan.set()
                            return "io-error", None, None
                        finally:
                            if wconn is not None:
                                if w_in_tx:
                                    try:
                                        wconn.execute("ROLLBACK")
                                    except Exception:
                                        pass
                                try:
                                    wconn.close()
                                except Exception:
                                    pass

                    # Close parent SQLite handle cleanly before spawning workers so zero
                    # SQLite connections/locks/-shm mmaps exist across os.fork().
                    if in_tx:
                        conn.execute("ROLLBACK")
                        in_tx = False
                    conn.close()
                    conn = None

                    total_ws_rows = sum(
                        ws_msg_counts.get(sid, 0) + ws_part_counts.get(sid, 0)
                        for sid in target_sids
                    )
                    n_fork = min(6, max(1, os.cpu_count() or 2), len(target_sids))
                    use_fork = (
                        n_fork >= 2
                        and sys.platform == "linux"
                        and hasattr(os, "fork")
                        and hasattr(os, "pipe")
                        and hasattr(os, "waitpid")
                        and threading.active_count() == 1
                        and len(target_sids) >= 8
                        and total_ws_rows >= 2000
                    )
                    fork_completed = False
                    if use_fork:
                        fork_groups = _bucket_sids(n_fork)
                        child_pipes = {}  # rfd -> [pid, bytearray]
                        open_rfds = []
                        spawned_pids = []
                        reaped_pids = set()
                        fork_failed = False
                        try:
                            for grp in fork_groups:
                                rfd, wfd = os.pipe()
                                try:
                                    os.set_inheritable(rfd, False)
                                    os.set_inheritable(wfd, False)
                                except OSError:
                                    pass
                                try:
                                    pid = os.fork()
                                except OSError:
                                    os.close(rfd)
                                    os.close(wfd)
                                    fork_failed = True
                                    break
                                if pid == 0:
                                    try:
                                        try:
                                            os.close(rfd)
                                        except OSError:
                                            pass
                                        for prev_rfd in list(child_pipes):
                                            try:
                                                os.close(prev_rfd)
                                            except OSError:
                                                pass
                                        err_r, l_m, l_p = _scan_scoped_bucket(grp)
                                        c_hashes = {}
                                        c_dup = []
                                        if err_r is None:
                                            for sid in grp:
                                                ms = l_m.get(sid)
                                                ps = l_p.get(sid)
                                                if (
                                                    len(ms or ()) != ws_msg_counts.get(sid, 0)
                                                    or len(ps or ()) != ws_part_counts.get(sid, 0)
                                                ):
                                                    err_r = "pre-mid-mismatch"
                                                    break
                                                dig = _finalize_session_digest(sid, ms, ps)
                                                if dig is None:
                                                    c_dup.append(sid)
                                                else:
                                                    c_hashes[sid] = dig
                                        reply_bytes = json.dumps(
                                            {
                                                "err": err_r,
                                                "hashes": c_hashes if err_r is None else None,
                                                "dup": c_dup if err_r is None else None,
                                            },
                                            separators=(",", ":"),
                                        ).encode("utf-8")
                                        view = memoryview(reply_bytes)
                                        sent = 0
                                        while sent < len(view):
                                            n = os.write(wfd, view[sent:])
                                            if n <= 0:
                                                break
                                            sent += n
                                    except BaseException:
                                        try:
                                            os.write(
                                                wfd,
                                                b'{"err":"io-error","hashes":null,"dup":null}',
                                            )
                                        except OSError:
                                            pass
                                    finally:
                                        try:
                                            os.close(wfd)
                                        except OSError:
                                            pass
                                        os._exit(0)
                                spawned_pids.append(pid)
                                child_pipes[rfd] = [pid, bytearray()]
                                open_rfds.append(rfd)
                                try:
                                    os.close(wfd)
                                except OSError:
                                    pass
                                os.set_blocking(rfd, False)

                            if not fork_failed:
                                read_err = None
                                total_read = 0
                                while open_rfds:
                                    rem = scan_deadline - time.monotonic()
                                    if rem <= 0:
                                        read_err = "deadline"
                                        break
                                    ready, _, _ = select.select(
                                        open_rfds, [], [], min(0.25, rem)
                                    )
                                    for rfd in ready:
                                        buf = child_pipes[rfd][1]
                                        while True:
                                            try:
                                                chunk = os.read(rfd, 65536)
                                            except BlockingIOError:
                                                break
                                            except OSError:
                                                read_err = "io-error"
                                                chunk = b""
                                            if not chunk:
                                                open_rfds.remove(rfd)
                                                try:
                                                    os.close(rfd)
                                                except OSError:
                                                    pass
                                                break
                                            if total_read + len(chunk) > MAX_DB_HASHES_PAYLOAD:
                                                read_err = "io-error"
                                                open_rfds.remove(rfd)
                                                try:
                                                    os.close(rfd)
                                                except OSError:
                                                    pass
                                                break
                                            total_read += len(chunk)
                                            buf.extend(chunk)
                                        if read_err is not None:
                                            break
                                    if read_err is not None:
                                        break
                                if read_err is not None:
                                    return _unavail(read_err)
                                # Reap all children and verify clean exit status.
                                for pid in spawned_pids:
                                    _, status = os.waitpid(pid, 0)
                                    reaped_pids.add(pid)
                                    if not (
                                        os.WIFEXITED(status)
                                        and os.WEXITSTATUS(status) == 0
                                    ):
                                        return _unavail("io-error")
                                fork_hashes = {}
                                fork_dup = []
                                first_err = None
                                allowed_child_errs = frozenset(
                                    (
                                        "schema-invalid",
                                        "data-invalid",
                                        "pre-mid-mismatch",
                                        "deadline",
                                        "sqlite-error",
                                        "io-error",
                                    )
                                )
                                for _rfd, (_pid, raw_buf) in child_pipes.items():
                                    try:
                                        parsed = json.loads(raw_buf.decode("utf-8"))
                                    except Exception:
                                        return _unavail("io-error")
                                    if not isinstance(parsed, dict):
                                        return _unavail("io-error")
                                    err_r = parsed.get("err")
                                    if err_r is not None:
                                        if first_err is None or first_err == "aborted":
                                            first_err = str(err_r)
                                        continue
                                    ch = parsed.get("hashes")
                                    cd = parsed.get("dup")
                                    if not isinstance(ch, dict) or not isinstance(cd, list):
                                        return _unavail("io-error")
                                    fork_hashes.update(ch)
                                    fork_dup.extend(cd)
                                if first_err is not None:
                                    return _unavail(
                                        first_err
                                        if first_err in allowed_child_errs
                                        else "io-error"
                                    )
                                if time.monotonic() > scan_deadline:
                                    return _unavail("deadline")
                                if fork_dup:
                                    ineligible.update(fork_dup)
                                precomputed_hashes = fork_hashes
                                fork_completed = True
                        finally:
                            for rfd in list(open_rfds):
                                try:
                                    os.close(rfd)
                                except OSError:
                                    pass
                            for pid in spawned_pids:
                                if pid not in reaped_pids:
                                    try:
                                        os.kill(pid, signal.SIGKILL)
                                    except OSError:
                                        pass
                                    try:
                                        os.waitpid(pid, 0)
                                    except OSError:
                                        pass

                    if not fork_completed:
                        # Under Python's GIL, 2 threads outperform 4 threads by avoiding
                        # heavy lock contention in _hash_row while overlapping SQLite I/O.
                        n_threads = (
                            min(2, max(1, os.cpu_count() or 2), len(target_sids))
                            if len(target_sids) >= 8
                            else 1
                        )
                        sid_groups = _bucket_sids(n_threads)
                        if len(sid_groups) == 1:
                            worker_results = [_scan_scoped_bucket(sid_groups[0])]
                        else:
                            worker_results = []
                            with concurrent.futures.ThreadPoolExecutor(
                                max_workers=len(sid_groups)
                            ) as pool:
                                futs = [
                                    pool.submit(_scan_scoped_bucket, grp)
                                    for grp in sid_groups
                                ]
                                try:
                                    for fut in futs:
                                        worker_results.append(fut.result())
                                except BaseException:
                                    abort_scan.set()
                                    raise

                        first_err = None
                        for err_reason, _lm, _lp in worker_results:
                            if err_reason is not None:
                                if first_err is None or first_err == "aborted":
                                    first_err = err_reason
                        if first_err is not None:
                            return _unavail(
                                "io-error" if first_err == "aborted" else first_err
                            )
                        if time.monotonic() > scan_deadline:
                            return _unavail("deadline")
                        for _err, l_msgs, l_parts in worker_results:
                            if l_msgs:
                                for msid, items in l_msgs.items():
                                    msg_hashes.setdefault(msid, []).extend(items)
                            if l_parts:
                                for psid, items in l_parts.items():
                                    part_hashes.setdefault(psid, []).extend(items)
                        for sid in target_sids:
                            if (
                                len(msg_hashes.get(sid, ())) != ws_msg_counts.get(sid, 0)
                                or len(part_hashes.get(sid, ())) != ws_part_counts.get(sid, 0)
                            ):
                                return _unavail("pre-mid-mismatch")
            else:
                # Scan 3: session_part (parallel rowid-partitioned when large, else single-threaded).
                def _scan_part_cursor(pcur, skip_ineligible):
                    p_cols = [d[0] for d in (pcur.description or ())]
                    if p_cols != table_cols["session_part"]:
                        return "schema-invalid", None, None
                    p_mid_idx = p_cols.index("message_id")
                    p_sid_idx = p_cols.index("session_id")
                    p_ord_idx = p_cols.index("ordinal")
                    local_parts = {}
                    local_inelig = set()
                    for row in pcur:
                        pmid = _as_str(row[p_mid_idx])
                        psid = _as_str(row[p_sid_idx])
                        pord = row[p_ord_idx]
                        if psid not in all_sids and (
                            not isinstance(psid, str) or sid_re.fullmatch(psid) is None
                        ):
                            return "data-invalid", None, None
                        expected_sid = (
                            msg_to_sid.get(pmid) if isinstance(pmid, str) else None
                        )
                        if (
                            directory is not None
                            and psid not in session_rows
                            and (
                                expected_sid is None
                                or expected_sid not in session_rows
                            )
                        ):
                            continue
                        if (
                            not isinstance(pmid, str)
                            or not pmid
                            or type(pord) is not int
                            or expected_sid is None
                            or psid != expected_sid
                        ):
                            if directory is None or psid in session_rows:
                                local_inelig.add(psid)
                            if expected_sid is not None and (
                                directory is None or expected_sid in session_rows
                            ):
                                local_inelig.add(expected_sid)
                            continue
                        if (
                            psid in session_rows
                            and psid not in skip_ineligible
                            and psid not in local_inelig
                        ):
                            local_parts.setdefault(psid, []).append(
                                (pmid, pord, _hash_row(row))
                            )
                    return None, local_parts, local_inelig

                has_user_rowid = any(
                    col.lower() == "_rowid_" for col in table_cols["session_part"]
                )
                n_workers = min(4, max(1, os.cpu_count() or 2))
                rowid_bounds = None
                if PART_PARALLEL_ENABLED and not has_user_rowid and n_workers > 1:
                    try:
                        bounds = conn.execute(
                            f'SELECT MIN(_rowid_), MAX(_rowid_) FROM main."{part_tbl}"'
                        ).fetchone()
                    except sqlite3.OperationalError:
                        if deadline_hit or time.monotonic() > scan_deadline:
                            return _unavail("deadline")
                        bounds = None
                    if (
                        bounds is not None
                        and type(bounds[0]) is int
                        and type(bounds[1]) is int
                        and bounds[1] - bounds[0] >= PART_PARALLEL_MIN_SPAN
                    ):
                        rowid_bounds = (bounds[0], bounds[1])

                if rowid_bounds is not None:
                    import concurrent.futures
                    import threading

                    min_id, max_id = rowid_bounds
                    span = max_id - min_id + 1
                    eff_workers = min(n_workers, span)
                    step, rem = divmod(span, eff_workers)
                    ranges = []
                    cur_lo = min_id
                    for idx in range(eff_workers):
                        width = step + (1 if idx < rem else 0)
                        cur_hi = cur_lo + width - 1
                        ranges.append((cur_lo, cur_hi))
                        cur_lo = cur_hi + 1

                    abort_scan = threading.Event()
                    initial_inelig = frozenset(ineligible)

                    def _scan_part_range(lo, hi):
                        if abort_scan.is_set():
                            return "aborted", None, None
                        if time.monotonic() > scan_deadline:
                            abort_scan.set()
                            return "deadline", None, None
                        wconn = None
                        w_in_tx = False
                        w_deadline_hit = False
                        try:
                            w_busy_ms = min(
                                5000,
                                max(
                                    100,
                                    int(
                                        max(0.0, scan_deadline - time.monotonic())
                                        * 1000
                                    ),
                                ),
                            )
                            wconn = sqlite3.connect(
                                uri,
                                uri=True,
                                timeout=w_busy_ms / 1000.0,
                                isolation_level=None,
                            )
                            wconn.text_factory = _TextBytes

                            def _w_progress():
                                nonlocal w_deadline_hit
                                if abort_scan.is_set():
                                    return 1
                                if time.monotonic() > scan_deadline:
                                    w_deadline_hit = True
                                    abort_scan.set()
                                    return 1
                                return 0

                            wconn.set_progress_handler(_w_progress, 10000)
                            wconn.execute("PRAGMA trusted_schema=OFF")
                            wconn.execute("PRAGMA query_only=ON")
                            wconn.execute(f"PRAGMA busy_timeout={w_busy_ms}")
                            wconn.execute("BEGIN")
                            w_in_tx = True
                            wcur = wconn.execute(
                                f'SELECT * FROM main."{part_tbl}" '
                                "WHERE _rowid_ >= ? AND _rowid_ <= ?",
                                (lo, hi),
                            )
                            err_reason, l_parts, l_inelig = _scan_part_cursor(
                                wcur, initial_inelig
                            )
                            if err_reason is not None:
                                abort_scan.set()
                                return err_reason, None, None
                            return None, l_parts, l_inelig
                        except sqlite3.Error:
                            if w_deadline_hit or time.monotonic() > scan_deadline:
                                abort_scan.set()
                                return "deadline", None, None
                            if abort_scan.is_set():
                                return "aborted", None, None
                            abort_scan.set()
                            return "sqlite-error", None, None
                        except (UnicodeDecodeError, ValueError):
                            abort_scan.set()
                            return "data-invalid", None, None
                        except OSError:
                            abort_scan.set()
                            return "io-error", None, None
                        except Exception:
                            abort_scan.set()
                            return "io-error", None, None
                        finally:
                            if wconn is not None:
                                if w_in_tx:
                                    try:
                                        wconn.execute("ROLLBACK")
                                    except Exception:
                                        pass
                                try:
                                    wconn.close()
                                except Exception:
                                    pass

                    worker_results = []
                    with concurrent.futures.ThreadPoolExecutor(
                        max_workers=len(ranges)
                    ) as pool:
                        futs = [
                            pool.submit(_scan_part_range, lo, hi) for lo, hi in ranges
                        ]
                        try:
                            for fut in futs:
                                worker_results.append(fut.result())
                        except BaseException:
                            abort_scan.set()
                            raise

                    first_err = None
                    for err_reason, _lp, _li in worker_results:
                        if err_reason is not None:
                            if first_err is None or first_err == "aborted":
                                first_err = err_reason
                    if first_err is not None:
                        return _unavail(
                            "io-error" if first_err == "aborted" else first_err
                        )
                    if time.monotonic() > scan_deadline:
                        return _unavail("deadline")
                    for _err, _lp, l_inelig in worker_results:
                        if l_inelig:
                            ineligible.update(l_inelig)
                    for _err, l_parts, _li in worker_results:
                        if l_parts:
                            for psid, items in l_parts.items():
                                if psid not in ineligible:
                                    part_hashes.setdefault(psid, []).extend(items)
                else:
                    cur = conn.execute(f'SELECT * FROM main."{part_tbl}"')
                    err_reason, l_parts, l_inelig = _scan_part_cursor(cur, ineligible)
                    if err_reason is not None:
                        return _unavail(err_reason)
                    if l_inelig:
                        ineligible.update(l_inelig)
                    if l_parts:
                        for psid, items in l_parts.items():
                            if psid not in ineligible:
                                part_hashes.setdefault(psid, []).extend(items)

            if time.monotonic() > scan_deadline:
                return _unavail("deadline")

        if not blob_v2_scanned:
            bv2_err = _scan_blob_v2()
            if bv2_err is not None:
                return _unavail(bv2_err)

        post_state, err = _capture_disk_state(fd, change_reason="mid-post-mismatch")
        if err is not None:
            return _unavail(err)
        if not _pre_mid_compatible(mid_state, post_state) or post_state[6] != mid_state[6]:
            return _unavail("mid-post-mismatch")
        blobs_post_exists = os.path.lexists(blobs_dir_pre)
        post_disk_sha = (
            _disk_state_digest(post_state, blobs_post_exists)
            if not blobs_pre_exists and not blobs_post_exists
            else None
        )
        if post_disk_sha != pre_disk_sha:
            post_disk_sha = None

        if precomputed_hashes is not None:
            expected_sids = set(session_rows) - ineligible
            if set(precomputed_hashes) != expected_sids:
                return _unavail("pre-mid-mismatch")
            hashes = precomputed_hashes
        else:
            hashes = {}
            for sid in session_rows:
                if time.monotonic() > scan_deadline:
                    return _unavail("deadline")
                if sid in ineligible:
                    continue
                dig = _finalize_session_digest(
                    sid, msg_hashes.get(sid), part_hashes.get(sid)
                )
                if dig is None:
                    ineligible.add(sid)
                    continue
                hashes[sid] = dig

        out = {
            "ok": True,
            "available": True,
            "schema_sha256": schema_sha256,
            "hashes": hashes,
            "ineligible": (
                sorted(ineligible & set(session_rows))
                if directory is not None
                else sorted(ineligible)
            ),
        }
        if post_disk_sha is not None:
            out["disk_state_sha256"] = post_disk_sha
        return out
    except sqlite3.Error:
        if deadline_hit or (scan_deadline is not None and time.monotonic() > scan_deadline):
            return _unavail("deadline")
        return _unavail("sqlite-error")
    except ValueError:
        return _unavail("data-invalid")
    except OSError:
        return _unavail("io-error")
    except Exception:
        return _unavail("io-error")
    finally:
        if conn is not None:
            if in_tx:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
            try:
                conn.close()
            except Exception:
                pass
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _activity_probe(client, deadline):
    t0 = time.monotonic()
    try:
        active = client.get("/api/session/active", deadline, activity=True)
    except (TimeoutError, socket.timeout):
        return None, {
            "phase": "foreground",
            "kind": "timeout",
            "elapsed_s": max(0.0, time.monotonic() - t0),
        }
    except FixedError as exc:
        kind = "timeout" if str(exc) == NOT_READY else "transport"
        return None, {
            "phase": "foreground",
            "kind": kind,
            "elapsed_s": max(0.0, time.monotonic() - t0),
        }
    except _HTTPStatus:
        return None, {
            "phase": "foreground",
            "kind": "http",
            "elapsed_s": max(0.0, time.monotonic() - t0),
        }
    except (ValueError, RecursionError):
        return None, {
            "phase": "foreground",
            "kind": "json",
            "elapsed_s": max(0.0, time.monotonic() - t0),
        }
    except Exception:
        return None, {
            "phase": "foreground",
            "kind": "transport",
            "elapsed_s": max(0.0, time.monotonic() - t0),
        }
    fg_s = max(0.0, time.monotonic() - t0)
    active_data = active.get("data") if isinstance(active, dict) else None
    if not isinstance(active_data, dict) or any(
        not isinstance(ident, str)
        or re.fullmatch(r"ses[A-Za-z0-9_-]+", ident) is None
        or not isinstance(state, dict)
        or state.get("type") != "running"
        for ident, state in active_data.items()
    ):
        return {"active": active, "foreground_s": fg_s}, None
    t1 = time.monotonic()
    try:
        jobs = client.get("/api/experimental/job", deadline, activity=True)
    except (TimeoutError, socket.timeout):
        return None, {
            "phase": "background",
            "kind": "timeout",
            "elapsed_s": max(0.0, time.monotonic() - t1),
            "foreground_s": fg_s,
            "active": active,
        }
    except FixedError as exc:
        kind = "timeout" if str(exc) == NOT_READY else "transport"
        return None, {
            "phase": "background",
            "kind": kind,
            "elapsed_s": max(0.0, time.monotonic() - t1),
            "foreground_s": fg_s,
            "active": active,
        }
    except _HTTPStatus:
        return None, {
            "phase": "background",
            "kind": "http",
            "elapsed_s": max(0.0, time.monotonic() - t1),
            "foreground_s": fg_s,
            "active": active,
        }
    except (ValueError, RecursionError):
        return None, {
            "phase": "background",
            "kind": "json",
            "elapsed_s": max(0.0, time.monotonic() - t1),
            "foreground_s": fg_s,
            "active": active,
        }
    except Exception:
        return None, {
            "phase": "background",
            "kind": "transport",
            "elapsed_s": max(0.0, time.monotonic() - t1),
            "foreground_s": fg_s,
            "active": active,
        }
    bg_s = max(0.0, time.monotonic() - t1)
    return {
        "active": active,
        "jobs": jobs,
        "foreground_s": fg_s,
        "background_s": bg_s,
    }, None


def _on_fs(fd, magic):
    import ctypes
    result = (ctypes.c_long * 32)()
    libc = ctypes.CDLL(None)
    return libc.fstatfs(ctypes.c_int(fd), ctypes.byref(result)) == 0 and result[0] == magic


def _self_writer():
    pid = os.getpid()
    proc = os.open("/proc", DIR_FLAGS)
    try:
        if not _on_fs(proc, PROC_SUPER_MAGIC):
            raise ValueError("procfs")
        pdir = os.open(str(pid), DIR_FLAGS, dir_fd=proc)
        try:
            sfd = os.open("stat", READ_FLAGS, dir_fd=pdir)
            try:
                info = os.fstat(sfd)
                if not stat.S_ISREG(info.st_mode) or info.st_dev != os.fstat(pdir).st_dev:
                    raise ValueError("stat")
                raw = os.read(sfd, 4096)
            finally:
                os.close(sfd)
        finally:
            os.close(pdir)
    finally:
        os.close(proc)
    prefix, end, tail = raw.rpartition(b") ")
    fields = tail.split()
    if not end or not prefix.startswith(f"{pid} (".encode("ascii")) or len(fields) <= 19:
        raise ValueError("stat-parse")
    token = fields[19]
    if not re.fullmatch(rb"[0-9]{1,16}", token):
        raise ValueError("ticks")
    ticks = int(token)
    if ticks <= 0 or ticks > (2**53 - 1):
        raise ValueError("ticks")
    return {"pid": pid, "start_ticks": ticks}


def _validate_status(snap):
    if not isinstance(snap, dict) or set(snap) != STATUS_FIELDS:
        return None
    if type(snap["version"]) is not int or snap["version"] != 1:
        return None
    if not isinstance(snap["state"], str) or snap["state"] not in STATUS_STATES:
        return None
    reason = snap["reason"]
    if reason is not None and (not isinstance(reason, str) or reason not in STATUS_REASONS):
        return None
    for key in ("synced", "total", "pending", "busy"):
        val = snap[key]
        if type(val) is not int or not 0 <= val <= STATUS_MAX_COUNT:
            return None
    pct = snap["percent"]
    if type(pct) is not int or not 0 <= pct <= 100:
        return None
    ts = snap["updated_at"]
    if type(ts) not in (int, float) or not math.isfinite(ts) or not 0 < ts <= (2**53 - 1):
        return None
    return {
        "version": 1,
        "state": snap["state"],
        "reason": reason,
        "synced": snap["synced"],
        "total": snap["total"],
        "pending": snap["pending"],
        "busy": snap["busy"],
        "percent": pct,
        "updated_at": float(ts),
    }


def _private_reg(info, uid):
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == uid
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_nlink == 1
    )


class _StatusStore:
    def __init__(self, status_dir):
        parts = [p for p in status_dir.rstrip("/").split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            raise ValueError("status-dir")
        self.parent_parts = parts[:-1]
        self.leaf = parts[-1]
        self.under_shm = len(parts) >= 2 and parts[0] == "dev" and parts[1] == "shm"
        self.uid = os.geteuid()
        self.generation = os.urandom(16).hex()
        self.writer = _self_writer()
        self.parent_fd = None
        self.dir_fd = None
        self.published = None
        self._counter = 0

        fd = os.open("/", DIR_FLAGS)
        try:
            for idx, part in enumerate(self.parent_parts):
                nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = nxt
                if self.under_shm and idx == 1:
                    mode = os.fstat(fd).st_mode
                    if not _on_fs(fd, TMPFS_MAGIC) or ((mode & 0o022) and not (mode & stat.S_ISVTX)):
                        raise ValueError("shm")
            self.parent_fd = fd
            fd = None
            try:
                os.mkdir(self.leaf, 0o700, dir_fd=self.parent_fd)
            except FileExistsError:
                pass
            self.dir_fd = os.open(self.leaf, DIR_FLAGS, dir_fd=self.parent_fd)
            self._check()
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self.close()
            raise

    def _check(self):
        pinfo = os.fstat(self.parent_fd)
        dinfo = os.fstat(self.dir_fd)
        linfo = os.stat(self.leaf, dir_fd=self.parent_fd, follow_symlinks=False)
        if (
            (linfo.st_dev, linfo.st_ino) != (dinfo.st_dev, dinfo.st_ino)
            or dinfo.st_dev != pinfo.st_dev
            or not stat.S_ISDIR(dinfo.st_mode)
            or dinfo.st_uid != self.uid
            or stat.S_IMODE(dinfo.st_mode) != 0o700
            or (self.under_shm and not _on_fs(self.dir_fd, TMPFS_MAGIC))
        ):
            raise ValueError("dir-check")

    def write(self, snap):
        clean = _validate_status(snap)
        if clean is None:
            return False
        self._check()
        record = {
            **clean,
            "generation": self.generation,
            "writer": self.writer,
        }
        payload = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > STATUS_MAX_BYTES:
            return False
        try:
            cur = os.stat(STATUS_FILE, dir_fd=self.dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            cur = None
        if cur is not None and not _private_reg(cur, self.uid):
            return False
        self._counter += 1
        tmp = f".status-{self.writer['pid']}-{self.generation[:8]}-{self._counter}.tmp"
        created = False
        try:
            tfd = os.open(
                tmp,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=self.dir_fd,
            )
            created = True
            try:
                os.fchmod(tfd, 0o600)
                view = memoryview(payload)
                while view:
                    n = os.write(tfd, view)
                    if n <= 0:
                        raise OSError("short-write")
                    view = view[n:]
                tinfo = os.fstat(tfd)
                stamp = (tinfo.st_dev, tinfo.st_ino)
            finally:
                os.close(tfd)
            self._check()
            os.replace(tmp, STATUS_FILE, src_dir_fd=self.dir_fd, dst_dir_fd=self.dir_fd)
            created = False
            self.published = stamp
            return True
        finally:
            if created:
                try:
                    os.unlink(tmp, dir_fd=self.dir_fd)
                except OSError:
                    pass

    def close(self):
        try:
            if self.published is not None and self.dir_fd is not None and self.parent_fd is not None:
                try:
                    self._check()
                    info = os.stat(STATUS_FILE, dir_fd=self.dir_fd, follow_symlinks=False)
                    if _private_reg(info, self.uid) and (info.st_dev, info.st_ino) == self.published:
                        os.unlink(STATUS_FILE, dir_fd=self.dir_fd)
                except (OSError, ValueError):
                    pass
        finally:
            self.published = None
            if self.dir_fd is not None:
                try:
                    os.close(self.dir_fd)
                except OSError:
                    pass
                self.dir_fd = None
            if self.parent_fd is not None:
                try:
                    os.close(self.parent_fd)
                except OSError:
                    pass
                self.parent_fd = None


def main():
    incoming, outgoing = sys.stdin.fileno(), sys.stdout.fileno()
    os.set_blocking(incoming, False)
    os.set_blocking(outgoing, False)
    pending, eof = bytearray(), object()
    worker_deadline = time.monotonic() + 45.0
    client = None
    status_store = None

    def stdin_eof():
        try:
            if not select.select([incoming], [], [], 0)[0]:
                return False
            chunk = os.read(incoming, 4096)
        except BlockingIOError:
            return False
        except OSError:
            return True
        if not chunk:
            return True
        pending.extend(chunk)
        return False

    def read_control(deadline):
        while b"\n" not in pending:
            if len(pending) >= MAX_CONTROL:
                raise FixedError(WORKER)
            wait = None if deadline is None else _remaining(deadline, MAX_ACTION)
            if not select.select([incoming], [], [], wait)[0]:
                raise FixedError(NOT_READY)
            try:
                chunk = os.read(incoming, min(4096, MAX_CONTROL - len(pending)))
            except BlockingIOError:
                continue
            if not chunk:
                if pending:
                    raise FixedError(WORKER)
                return eof
            pending.extend(chunk)
        end = pending.index(b"\n")
        line = bytes(pending[:end])
        del pending[: end + 1]
        return json.loads(line.decode("utf-8"))

    def write_reply(header, body=b"", *, end=None):
        for content in ((json.dumps(header, separators=(",", ":")) + "\n").encode("utf-8"), body):
            view = memoryview(content)
            while view:
                wait = _remaining(end, MAX_ACTION)
                if not select.select([], [outgoing], [], wait)[1]:
                    raise FixedError(NOT_READY)
                try:
                    written = os.write(outgoing, view[:65536])
                except BlockingIOError:
                    continue
                if written <= 0:
                    raise FixedError(WORKER)
                view = view[written:]

    try:
        init = read_control(worker_deadline)
        if init is eof:
            return
        if (
            not isinstance(init, dict)
            or not {"endpoint", "directory", "timeout"} <= set(init) <= {"endpoint", "directory", "timeout", "status_dir", "db_path"}
        ):
            raise FixedError(WORKER)
        directory, timeout = init["directory"], init["timeout"]
        status_dir = init.get("status_dir")
        db_path = init.get("db_path")
        if (
            not isinstance(directory, str)
            or not directory.startswith("/")
            or len(directory) > 4096
            or any(c in directory for c in "\0\r\n")
            or (
                status_dir is not None
                and (
                    not isinstance(status_dir, str)
                    or not status_dir.startswith("/")
                    or len(status_dir) > 4096
                    or any(c in status_dir for c in "\0\r\n")
                )
            )
            or (
                db_path is not None
                and (
                    not isinstance(db_path, str)
                    or not db_path.startswith("/")
                    or db_path.startswith("//")
                    or db_path == "/"
                    or len(db_path) > 4096
                    or any(c in db_path for c in "\0\r\n")
                    or os.path.normpath(db_path) != db_path
                )
            )
            or (
                timeout is not None
                and (
                    type(timeout) not in (int, float)
                    or not math.isfinite(timeout)
                    or not 0 < timeout <= 86400.0
                )
            )
        ):
            raise FixedError(WORKER)
        worker_deadline = None if timeout is None else time.monotonic() + timeout
        ep = init["endpoint"]
        if not isinstance(ep, dict) or set(ep) != {"url", "password"}:
            raise FixedError(ENDPOINT)
        url, password = ep["url"], ep["password"]
        if not isinstance(url, str) or not isinstance(password, str) or not password:
            raise FixedError(ENDPOINT)
        parsed = urlparse(url)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or not parsed.port
            or parsed.username
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise FixedError(ENDPOINT)
        client = _KeepAlive(parsed.port, password, abort_fd=incoming, abort_check=stdin_eof)
        if status_dir is not None:
            try:
                status_store = _StatusStore(status_dir)
            except Exception:
                status_store = None
        del init, ep, password, status_dir
        write_reply({"protocol": PROTOCOL}, end=worker_deadline)

        seq = 1
        while True:
            act_deadline = worker_deadline
            try:
                msg = read_control(worker_deadline)
                if msg is eof:
                    return
                if not isinstance(msg, dict) or type(msg.get("id")) is not int or msg["id"] != seq:
                    raise FixedError(WORKER)
                action = msg.get("action")
                if action not in ("sessions", "export", "export-wire", "activity", "status", "db_session_hashes"):
                    raise FixedError(WORKER)
                allowed = {"id", "action", "timeout"}
                if action in ("export", "export-wire"):
                    allowed.add("session")
                    allowed.add("if_not_match")
                    allowed.add("idle")
                if action == "export":
                    allowed.add("wire")
                if action == "status":
                    allowed.add("status")
                if action == "db_session_hashes":
                    allowed.add("directory")
                    allowed.add("if_unchanged_disk_state")
                if not set(msg) <= allowed:
                    raise FixedError(WORKER)
                req_timeout = msg.get("timeout", MAX_ACTION)
                if (
                    type(req_timeout) not in (int, float)
                    or not math.isfinite(req_timeout)
                    or not 0 < req_timeout <= MAX_ACTION
                ):
                    raise FixedError(WORKER)
                act_deadline = time.monotonic() + req_timeout
                if worker_deadline is not None:
                    act_deadline = min(act_deadline, worker_deadline)

                def reply_deadline():
                    grace = time.monotonic() + 2.0
                    return min(grace, worker_deadline) if worker_deadline is not None else grace

                if action == "status":
                    ok = False
                    if status_store is not None:
                        try:
                            ok = bool(status_store.write(msg.get("status")))
                        except Exception:
                            ok = False
                    write_reply({"id": seq, "status_ok": ok}, end=reply_deadline())
                    seq += 1
                    continue
                elif action == "db_session_hashes":
                    if "directory" in msg:
                        req_dir = msg["directory"]
                        if req_dir is not None and (
                            not isinstance(req_dir, str)
                            or not req_dir.startswith("/")
                            or len(req_dir) > 4096
                            or any(c in req_dir for c in "\0\r\n")
                        ):
                            raise FixedError(WORKER)
                    else:
                        req_dir = directory
                    req_disk_sha = msg.get("if_unchanged_disk_state")
                    if req_disk_sha is not None and (
                        not isinstance(req_disk_sha, str)
                        or re.fullmatch(r"[0-9a-f]{64}", req_disk_sha) is None
                    ):
                        raise FixedError(WORKER)
                    val = _db_session_hashes(
                        db_path,
                        act_deadline,
                        directory=req_dir,
                        if_unchanged_disk_state=req_disk_sha,
                    )
                    body = json.dumps(val, separators=(",", ":")).encode("utf-8")
                    header = {"id": seq, "size": len(body)}
                elif action == "sessions":
                    val = _session_inventory(client, directory, act_deadline)
                    body = json.dumps(val, separators=(",", ":")).encode("utf-8")
                    header = {"id": seq, "size": len(body)}
                elif action in ("export", "export-wire"):
                    sid = msg.get("session")
                    if not isinstance(sid, str) or len(sid) > 256 or re.fullmatch(r"ses[A-Za-z0-9_-]+", sid) is None:
                        raise FixedError(WORKER)
                    want_wire = action == "export-wire" or msg.get("wire") is True
                    if "wire" in msg and type(msg["wire"]) is not bool:
                        raise FixedError(WORKER)
                    if_not_match = msg.get("if_not_match")
                    if if_not_match is not None and (
                        not isinstance(if_not_match, str)
                        or re.fullmatch(r"[0-9a-f]{64}", if_not_match) is None
                    ):
                        raise FixedError(WORKER)
                    if "idle" in msg and type(msg["idle"]) is not bool:
                        raise FixedError(WORKER)
                    body, export_sha256, interrupted = _checked_export(
                        client,
                        sid,
                        act_deadline,
                        want_wire=want_wire,
                        if_not_match=if_not_match,
                        check_eof=stdin_eof,
                        idle=msg.get("idle", False),
                    )
                    if body is None:
                        write_reply(
                            {
                                "id": seq,
                                "unchanged": True,
                                "export_sha256": export_sha256,
                                "interrupted": interrupted,
                            },
                            end=reply_deadline(),
                        )
                        seq += 1
                        continue
                    header = {
                        "id": seq,
                        "size": len(body),
                        "export_sha256": export_sha256,
                        "interrupted": interrupted,
                    }
                    if want_wire:
                        header["wire"] = True
                else:
                    result, act_err = _activity_probe(client, act_deadline)
                    if act_err is not None:
                        write_reply({"id": seq, "activity_error": act_err}, end=reply_deadline())
                        seq += 1
                        continue
                    body = json.dumps(result, separators=(",", ":")).encode("utf-8")
                    header = {"id": seq, "size": len(body)}

                action_limit = {
                    "activity": MAX_ACTIVITY_PAYLOAD,
                    "sessions": MAX_SESSIONS_PAYLOAD,
                    "db_session_hashes": MAX_DB_HASHES_PAYLOAD,
                    "export": MAX_EXPORT_PAYLOAD,
                    "export-wire": MAX_EXPORT_PAYLOAD,
                }.get(action, MAX_PAYLOAD)
                if len(body) > min(action_limit, MAX_PAYLOAD):
                    del body
                    raise FixedError(OVERSIZED if action.startswith("export") else WORKER)
                write_reply(header, body, end=max(act_deadline, reply_deadline()))
                del body
            except _HTTPStatus as err:
                write_reply({"id": seq, "http_status": err.code}, end=reply_deadline())
                sys.exit(2)
            except FixedError as err:
                reason = str(err)
                reply = {"id": seq, "error": reason}
                if err.pending_reason is not None:
                    reply["pending_reason"] = err.pending_reason
                write_reply(reply, end=reply_deadline())
                if reason not in PENDING and reason != OVERSIZED:
                    sys.exit(2)
            except Exception:
                write_reply({"id": seq, "error": WORKER}, end=reply_deadline())
                sys.exit(2)
            seq += 1
    except FixedError:
        sys.exit(2)
    except SystemExit:
        raise
    except Exception:
        sys.exit(1)
    finally:
        if status_store is not None:
            try:
                status_store.close()
            except Exception:
                pass
        if client is not None:
            client.close()


if __name__ == "__main__":
    os.environ.clear()
    os.environ.update({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    os.umask(0o077)
    main()
