"""Shipped guarded-purge supplement, loaded with the bridge's fixed policy.

Not a standalone worker or an import dependency of ordinary native entrypoints.
"""

from decimal import Decimal
import hashlib
import json
import math
import os
from pathlib import PurePosixPath
import re
from urllib.parse import quote


def retained_project_parts(home, directory):
    root, target = PurePosixPath(home), PurePosixPath(directory)
    if not target.is_relative_to(root) or target == root:
        return ()
    parts = target.relative_to(root).parts
    # Do not exempt any dot/config/data directory or legacy storage path.
    if (
        str(target) != directory
        or not 1 <= len(parts) <= 64
        or any(name.startswith(".") or name == "storage" for name in parts)
    ):
        raise ValueError("unverified retained project path")
    return parts


def _retained_project(home, directory, binding):
    """Verify the two exact live mountpoints before exempting the project."""
    parts = retained_project_parts(home, directory)
    if (
        not parts
        or type(binding) is not list
        or len(binding) != 4
        or any(type(item) is not int or not 0 < item < 2**64 for item in binding)
    ):
        raise FixedError(PURGE_HOME_SCOPE)
    home_pair, project_pair = tuple(binding[:2]), tuple(binding[2:])
    if home_pair == project_pair:
        raise FixedError(PURGE_HOME_SCOPE)

    def kernel_path(path):
        return (
            os.fsencode(path)
            .replace(b"\\", b"\\134")
            .replace(b" ", b"\\040")
            .replace(b"\t", b"\\011")
            .replace(b"\n", b"\\012")
        )

    home_name, project_name = map(kernel_path, (home, directory))

    def check(info, home_mount):
        namespace = os.stat("/proc/self/ns/mnt")
        with open("/proc/self/mountinfo", "rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if (
            (info.st_dev, info.st_ino) != home_pair
            or len(raw) > 1024 * 1024
            or not raw.endswith(b"\n")
        ):
            raise FixedError(PURGE_HOME_SCOPE)
        rows = {}
        for line in raw.split(b"\n")[:-1]:
            fields = line.split(b" ", 5)
            if len(fields) != 6:
                raise FixedError(PURGE_HOME_SCOPE)
            name = fields[4]
            if name == home_name or name.startswith(home_name + b"/"):
                if name not in (home_name, project_name) or name in rows:
                    raise FixedError(PURGE_HOME_SCOPE)
                rows[name] = (int(fields[0]), int(fields[1]))
        project_mount, parent = rows.get(project_name, (0, 0))
        if (
            rows.get(home_name, (0, 0))[0] != home_mount
            or parent != home_mount
            or project_mount <= 0
            or project_mount == home_mount
        ):
            raise FixedError(PURGE_HOME_SCOPE)
        return (namespace.st_dev, namespace.st_ino), (project_mount, *project_pair)

    return parts, check


def _purge_decode_json(raw):
    """Keep ambiguous/rounded JSON from masquerading as faithful metadata."""

    def unique(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise FixedError(PURGE_METADATA_SCHEMA)
        return value

    def integer(token):
        if len(token) > 128:
            raise FixedError(PURGE_METADATA_LIMIT)
        if token == "-0":
            raise FixedError(PURGE_METADATA_SCHEMA)
        return int(token)

    def fraction(token):
        if len(token) > 128:
            raise FixedError(PURGE_METADATA_LIMIT)
        value = float(token)
        # Compare the decoded decimal spelling before ordinary float equality
        # can hide precision loss (including underflow or signed zero).
        if (
            not math.isfinite(value)
            or value == 0
            and token.startswith("-")
            or Decimal(token) != Decimal(repr(value))
        ):
            raise FixedError(PURGE_METADATA_SCHEMA)
        return value

    def invalid(_):
        raise FixedError(PURGE_METADATA_SCHEMA)

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique,
            parse_int=integer,
            parse_float=fraction,
            parse_constant=invalid,
        )
    except FixedError:
        raise
    except RecursionError:
        raise FixedError(PURGE_METADATA_LIMIT) from None
    except (ValueError, ArithmeticError):
        raise FixedError(PURGE_METADATA_SCHEMA) from None


def _purge_metadata_signature(value, limit=None):
    """Hash bounded canonical object data (None is the absent metadata tag)."""
    limit = _PURGE_METADATA_ROW_BYTES if limit is None else limit
    if value is not None and type(value) is not dict:
        raise FixedError(PURGE_METADATA_SCHEMA)
    remaining = _PURGE_METADATA_NODES

    def normalize(item, depth):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > _PURGE_METADATA_DEPTH:
            raise FixedError(PURGE_METADATA_LIMIT)
        kind = type(item)
        if item is None or kind is bool:
            return item
        if kind is str:
            if len(item) > limit:
                raise FixedError(PURGE_METADATA_LIMIT)
            return item
        if kind is float:
            if not math.isfinite(item) or item == 0 and math.copysign(1, item) < 0:
                raise FixedError(PURGE_METADATA_SCHEMA)
            # JSON has one number type. Do not equate booleans with numbers.
            if not item.is_integer():
                return item
            if abs(item) > _PURGE_SAFE_INTEGER:
                raise FixedError(PURGE_METADATA_SCHEMA)
            return int(item)
        if kind is int and abs(item) <= _PURGE_SAFE_INTEGER:
            return item
        if kind is list:
            return [normalize(child, depth + 1) for child in item]
        if kind is dict:
            if any(type(key) is not str for key in item):
                raise FixedError(PURGE_METADATA_SCHEMA)
            return {
                normalize(key, depth + 1): normalize(child, depth + 1)
                for key, child in item.items()
            }
        raise FixedError(PURGE_METADATA_SCHEMA)

    digest, size = hashlib.sha256(), 0
    encoder = json.JSONEncoder(
        ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    )
    try:
        for segment in encoder.iterencode(normalize(value, 0)):
            encoded = segment.encode("utf-8")
            size += len(encoded)
            if size > limit:
                raise FixedError(PURGE_METADATA_LIMIT)
            digest.update(encoded)
    except UnicodeError:
        raise FixedError(PURGE_METADATA_SCHEMA) from None
    return digest.hexdigest(), size


def _purge_native_metadata(info):
    if (
        type(info) is not dict
        or "metadata" in info
        and type(info["metadata"]) is not dict
    ):
        raise FixedError(PURGE_METADATA_SCHEMA)
    return _purge_metadata_signature(info.get("metadata"))


def _base_table(connection, name, reason):
    # Only fixed audited names are passed here. On ordinary rowid tables,
    # NOT INDEXED excludes optional indices from the independent witness.
    # SQLite can still choose an index for a WITHOUT ROWID table with this
    # spelling, so do not infer independence from the clause alone.
    rows = connection.execute(f"PRAGMA main.table_list('{name}')").fetchall()
    if (
        len(rows) != 1
        or len(rows[0]) < 5
        or rows[0][:3] != ("main", name, "table")
        or rows[0][4] != 0
    ):
        raise FixedError(reason)
    return f'main."{name}" NOT INDEXED'


def _purge_store_inventory(connection, directory):
    """Corroborate every source ID and its persisted metadata in one snapshot."""
    sessions = _base_table(connection, "session_v2", PURGE_METADATA_SCHEMA)
    column = [
        row
        for row in connection.execute("PRAGMA main.table_xinfo('session_v2')")
        if row[1] == "metadata"
    ]
    if (
        len(column) != 1
        or column[0][2].upper() != "TEXT"
        or (column[0][3], column[0][5], column[0][6]) != (0, 0, 0)
        or connection.execute("PRAGMA encoding").fetchone() != ("UTF-8",)
    ):
        raise FixedError(PURGE_METADATA_SCHEMA)
    # In both pinned releases RevertEvent.Staged writes session_v2.revert
    # (nullable JSON TEXT); Cleared/Committed reset it to SQL NULL. Refuse even
    # malformed non-NULL state without decoding or returning files/patches.
    if connection.execute(
        f"SELECT 1 FROM {sessions} WHERE revert IS NOT NULL LIMIT 1"
    ).fetchone():
        raise FixedError(PURGE_REVERT)
    for name in ("session", "message", "part"):
        kind = connection.execute(
            "SELECT type FROM main.sqlite_master WHERE name = ?", (name,)
        ).fetchall()
        if kind and (
            kind != [("table",)]
            or connection.execute(
                f"SELECT 1 FROM {_base_table(connection, name, PURGE_HOME_SCOPE)} LIMIT 1"
            ).fetchone()
        ):
            raise FixedError(PURGE_HOME_SCOPE)
    if connection.execute(
        f"SELECT 1 FROM {sessions} WHERE typeof(directory) != 'text' "
        "OR directory != ? COLLATE BINARY LIMIT 1",
        (directory,),
    ).fetchone():
        raise FixedError(PURGE_PROJECT_SCOPE)
    if connection.execute(
        f"SELECT 1 FROM {sessions} WHERE typeof(id) != 'text' "
        "OR length(CAST(id AS BLOB)) NOT BETWEEN 4 AND 128 LIMIT 1"
    ).fetchone():
        raise FixedError(PURGE_INVENTORY)
    if connection.execute(
        f"SELECT 1 FROM {sessions} WHERE typeof(metadata) NOT IN ('null','text') LIMIT 1"
    ).fetchone():
        raise FixedError(PURGE_METADATA_SCHEMA)
    if connection.execute(
        f"SELECT 1 FROM {sessions} WHERE length(CAST(metadata AS BLOB)) > ? LIMIT 1",
        (_PURGE_METADATA_ROW_BYTES,),
    ).fetchone():
        raise FixedError(PURGE_METADATA_LIMIT)
    rows = connection.execute(
        f"SELECT id, CAST(metadata AS BLOB) FROM {sessions} LIMIT ?",
        (PURGE_INVENTORY_LIMIT + 1,),
    )
    inventory, input_size, canonical_size = {}, 0, 0
    for ident, raw in rows:
        if ident in inventory or len(inventory) == PURGE_INVENTORY_LIMIT:
            raise FixedError(PURGE_INVENTORY)
        metadata = None
        if raw is not None:
            input_size += len(raw)
            if input_size > _PURGE_METADATA_TOTAL_BYTES:
                raise FixedError(PURGE_METADATA_LIMIT)
            metadata = _purge_decode_json(raw)
            if type(metadata) is not dict:
                raise FixedError(PURGE_METADATA_SCHEMA)
        digest, size = _purge_metadata_signature(metadata)
        canonical_size += size
        if canonical_size > _PURGE_METADATA_TOTAL_BYTES:
            raise FixedError(PURGE_METADATA_LIMIT)
        inventory[ident] = digest
    return inventory


def _purge_no_native_revert(info):
    if type(info) is not dict:
        raise FixedError(PURGE_INVENTORY)
    if info.get("revert") is not None:
        raise FixedError(PURGE_REVERT)


# Audited across the canonical stable 2.x (>= 2.4.0) capability contract:
# SessionStore orders messages by seq; SessionHistory.withParts prepends
# assistant parts in ordinal order to the inline tail; SessionTransfer
# exports only settled messages. Physical timestamps and ordinal numbers
# are not wire fields. These commitments cover the logical transcript.
_LAYOUTS = {
    "session_message": (
        ("id", "TEXT", 0, 1),
        ("session_id", "TEXT", 1, 0),
        ("type", "TEXT", 1, 0),
        ("seq", "INTEGER", 1, 0),
        ("time_created", "INTEGER", 1, 0),
        ("time_updated", "INTEGER", 1, 0),
        ("data", "TEXT", 1, 0),
    ),
    "session_part": (
        ("message_id", "TEXT", 1, 1),
        ("session_id", "TEXT", 1, 0),
        ("ordinal", "INTEGER", 1, 2),
        ("type", "TEXT", 1, 0),
        ("call_id", "TEXT", 0, 0),
        ("time_created", "INTEGER", 1, 0),
        ("time_updated", "INTEGER", 1, 0),
        ("data", "TEXT", 1, 0),
    ),
}


def _number(value):
    return type(value) is int and 0 <= value <= _PURGE_SAFE_INTEGER


def _inline_output(output):
    """A tool result whose whole content is inside the message."""
    if type(output) is not dict:
        return False
    if output.get("type") == "text":
        return type(output.get("text")) is str
    return (
        output.get("type") == "file"
        and type(output.get("mime")) is str
        and type(output.get("uri")) is str
        and output["uri"].startswith("data:")
    )


def _finished_tool(state):
    if type(state) is not dict:
        return False
    status, content = state.get("status"), state.get("content")
    if status == "completed":
        if not content:
            return False
    elif status == "error":
        error = state.get("error")
        if type(error) is not dict or type(error.get("message")) is not str:
            return False
        content = state.get("content", [])
    else:
        return False
    return type(content) is list and all(map(_inline_output, content))


# Entries OpenCode records between messages: (required, optional) field types.
_PURGE_EVENTS = {
    "agent-switched": ({"agent": (str,)}, {"previous": (str,)}),
    "model-switched": ({"model": (dict,)}, {"previous": (dict,)}),
    "location-switched": (
        {"location": (dict,)},
        {"previous": (dict, type(None)), "projectID": (str,), "subpath": (str,)},
    ),
    "idle": ({"outcome": (str,)}, {"error": (dict,)}),
    "system": ({"text": (str,)}, {"description": (str,)}),
    "synthetic": ({"text": (str,)}, {"description": (str,)}),
    "shell": (
        {"shellID": (str,), "command": (str,), "status": (str,)},
        {"exit": (int, float), "output": (dict,)},
    ),
    "compaction": (
        {"reason": (str,), "status": (str,)},
        {
            "summary": (str,),
            "error": (dict,),
            "model": (dict,),
            "cost": (int, float),
            "tokens": (dict,),
            "credentialID": (str,),
        },
    ),
}


def _finished_event(kind, item, when):
    """Accept only the finished shapes above; anything else stays refused."""
    if type(kind) is not str or kind not in _PURGE_EVENTS:
        return False
    required, optional = _PURGE_EVENTS[kind]
    allowed = {**required, **optional, "metadata": (dict,)}
    fields = item.keys() - {"id", "type", "time"}
    if not required.keys() <= fields <= allowed.keys() or any(
        type(item[name]) not in allowed[name] for name in fields
    ):
        return False
    if kind == "shell":
        return (
            item["status"] in ("exited", "timeout", "killed")
            and _number(when.get("completed"))
            and type(item.get("output", {"output": ""}).get("output")) is str
        )
    if kind == "compaction":
        return (item["status"], "summary" in item, "error" in item) in (
            ("completed", True, False),
            ("failed", False, True),
        )
    return kind != "idle" or item["outcome"] in ("succeeded", "failed", "interrupted")


class _Transcript:
    def __init__(self, session):
        if type(session) is not str or not re.fullmatch(
            r"ses[A-Za-z0-9_-]{1,125}", session
        ):
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        self.digest = hashlib.sha256(
            b"oc-box-purge-transcript/1\0" + session.encode("ascii") + b"\0"
        )
        self.ids = set()
        self.parts = self.size = 0

    def append(self, item):
        if type(item) is not dict:
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        ident, kind, when = item.get("id"), item.get("type"), item.get("time")
        if (
            type(ident) is not str
            or not re.fullmatch(r"msg[A-Za-z0-9_-]{1,253}", ident)
            or ident in self.ids
            or type(when) is not dict
            or not _number(when.get("created"))
        ):
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        if len(self.ids) == _PURGE_TRANSCRIPT_MESSAGES:
            raise FixedError(PURGE_TRANSCRIPT_LIMIT)
        if kind == "user":
            # An attachment qualifies only with its bytes inside the message.
            files = item.get("files", [])
            if (
                type(item.get("text")) is not str
                or type(files) is not list
                or not all(
                    type(file) is dict
                    and type(file.get("data")) is str
                    and type(file.get("mime")) is str
                    for file in files
                )
            ):
                raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        elif kind == "assistant":
            content = item.get("content")
            # A snapshot names undo data in the private home. It is not part of
            # the conversation, and history sync does not copy it either.
            if (
                not _number(when.get("completed"))
                or type(item.get("snapshot", {})) is not dict
                or type(content) is not list
            ):
                raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
            self.parts += len(content)
            if self.parts > _PURGE_TRANSCRIPT_PARTS:
                raise FixedError(PURGE_TRANSCRIPT_LIMIT)
            calls = set()
            for part in content:
                if type(part) is not dict:
                    raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
                if part.get("type") in ("text", "reasoning"):
                    if type(part.get("text")) is not str:
                        raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
                elif part.get("type") == "tool":
                    call = part.get("id")
                    if (
                        type(call) is not str
                        or not 1 <= len(call) <= 256
                        or call in calls
                        or not _finished_tool(part.get("state"))
                    ):
                        raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
                    calls.add(call)
                else:
                    raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        elif not _finished_event(kind, item, when):
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        try:
            # Reuse the type-sensitive canonical JSON and depth/node bounds.
            digest, size = _purge_metadata_signature(item, _PURGE_TRANSCRIPT_ROW_BYTES)
        except FixedError as error:
            raise _transcript_error(error) from None
        self.size += size
        if size > _PURGE_TRANSCRIPT_ROW_BYTES or self.size > _PURGE_TRANSCRIPT_BYTES:
            raise FixedError(PURGE_TRANSCRIPT_LIMIT)
        self.ids.add(ident)
        self.digest.update(bytes.fromhex(digest))


def _transcript_error(error):
    return FixedError(
        PURGE_TRANSCRIPT_LIMIT
        if str(error) == PURGE_METADATA_LIMIT
        else PURGE_TRANSCRIPT_SCHEMA
    )


def transcript_signature(session, messages):
    if type(messages) is not list:
        raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
    transcript = _Transcript(session)
    for item in messages:
        transcript.append(item)
    return transcript.digest.hexdigest()


def store_transcripts(connection, inventory, *, selected=None):
    """Reconstruct bounded logical messages from independently checked SQLite rows."""
    bases = {}
    for table, layout in _LAYOUTS.items():
        bases[table] = _base_table(connection, table, PURGE_TRANSCRIPT_SCHEMA)
        if [
            (row[1], row[2].upper(), row[3], row[5], row[6])
            for row in connection.execute(f"PRAGMA main.table_xinfo('{table}')")
        ] != [(*field, 0) for field in layout]:
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)

    total = 0

    def read_rows(table, columns, order, count, scope, params):
        nonlocal total
        base = bases[table]
        invalid = []
        for column, kind, required, _ in _LAYOUTS[table]:
            condition = f"typeof({column}) != '{kind.lower()}'"
            if kind == "TEXT" and column != "data":
                condition += f" OR length(CAST({column} AS BLOB)) NOT BETWEEN 1 AND 256"
            if (
                not required and column != "id"
            ):  # A textual primary-key ID is still required.
                condition = f"{column} IS NOT NULL AND ({condition})"
            invalid.append(f"({condition})")
        if connection.execute(
            f"SELECT 1 FROM {base} WHERE ({scope}) AND ({' OR '.join(invalid)}) LIMIT 1",
            params,
        ).fetchone():
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        if connection.execute(
            f"SELECT 1 FROM {base} WHERE ({scope}) AND length(CAST(data AS BLOB)) > ? LIMIT 1",
            (*params, _PURGE_TRANSCRIPT_ROW_BYTES),
        ).fetchone():
            raise FixedError(PURGE_TRANSCRIPT_LIMIT)
        for index, row in enumerate(
            connection.execute(
                f"SELECT {columns}, CAST(data AS BLOB) FROM {base} WHERE {scope} "
                f"ORDER BY {order} LIMIT ?",
                (*params, count + 1),
            )
        ):
            raw = row[-1]
            total += len(raw)
            if index == count or total > _PURGE_TRANSCRIPT_BYTES:
                raise FixedError(PURGE_TRANSCRIPT_LIMIT)
            try:
                value = _purge_decode_json(raw)
            except FixedError as error:
                raise _transcript_error(error) from None
            if type(value) is not dict:
                raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
            yield (*row[:-1], value)

    messages = {sid: [] for sid in (inventory if selected is None else (selected,))}
    owners, last_seq, parts = {}, {}, {}
    for ident, sid, kind, seq, value in read_rows(
        "session_message",
        "id, session_id, type, seq",
        "session_id COLLATE BINARY, seq, id",
        _PURGE_TRANSCRIPT_MESSAGES,
        "1" if selected is None else "session_id = ? COLLATE BINARY",
        () if selected is None else (selected,),
    ):
        if (
            sid not in messages
            or ident in owners
            or not _number(seq)
            or seq <= last_seq.get(sid, -1)
            or "id" in value
            or "type" in value
        ):
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        owners[ident] = (sid, kind)
        last_seq[sid] = seq
        messages[sid].append({**value, "id": ident, "type": kind})

    ordinals = {}
    for ident, sid, ordinal, kind, call, value in read_rows(
        "session_part",
        "message_id, session_id, ordinal, type, call_id",
        "message_id COLLATE BINARY, ordinal",
        _PURGE_TRANSCRIPT_PARTS,
        "1"
        if selected is None
        else (
            "session_id = ? COLLATE BINARY OR message_id IN "
            f"(SELECT id FROM {bases['session_message']} WHERE session_id = ? COLLATE BINARY)"
        ),
        () if selected is None else (selected, selected),
    ):
        if (
            owners.get(ident) != (sid, "assistant")
            or not _number(ordinal)
            or ordinal <= ordinals.get(ident, -1)
            or value.get("type") != kind
            or (call != value.get("id") if kind == "tool" else call is not None)
        ):
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        ordinals[ident] = ordinal
        parts.setdefault(ident, []).append(value)

    projected, size, count = {}, 0, 0
    for sid, items in messages.items():
        transcript = _Transcript(sid)
        for item in items:
            if item["id"] in parts:
                inline = item.get("content", [])
                if type(inline) is not list:
                    raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
                item["content"] = parts[item["id"]] + inline
            transcript.append(item)
        size += transcript.size
        count += transcript.parts
        if size > _PURGE_TRANSCRIPT_BYTES or count > _PURGE_TRANSCRIPT_PARTS:
            raise FixedError(PURGE_TRANSCRIPT_LIMIT)
        projected[sid] = transcript.digest.hexdigest()
    return projected


def _pages(request, path, deadline, max_body, reason, *, first_order="&order=asc"):
    cursor, cursors = None, set()
    while True:
        page = request(
            "GET",
            path + ("&cursor=" + quote(cursor, safe="") if cursor else first_order),
            deadline=deadline,
            max_body=max_body,
            decode=_purge_decode_json,
        )
        if (
            type(page) is not dict
            or set(page) != {"data", "cursor"}
            or type(page["data"]) is not list
            or len(page["data"]) > 100
            or type(page["cursor"]) is not dict
            or set(page["cursor"]) != {"next", "previous"}
        ):
            raise FixedError(reason)
        if not page["data"]:
            if page["cursor"] != {"previous": None, "next": None}:
                raise FixedError(reason)
            return
        if any(
            type(value) is not str or not 1 <= len(value) <= 4096
            for value in page["cursor"].values()
        ):
            raise FixedError(reason)
        cursor = page["cursor"]["next"]
        if cursor in cursors:
            raise FixedError(reason)
        cursors.add(cursor)
        yield from page["data"]


def session_inventory(request, directory, expected, deadline, *, transcripts):
    """Unfiltered, exhaustive native listing, corroborated against SQLite."""
    values, seen, last, metadata_size = [], set(), None, 0
    for info in _pages(
        request,
        "/api/session?order=asc&limit=100",
        deadline,
        4 * 1024 * 1024,
        PURGE_INVENTORY,
        first_order="",
    ):
        web_session_info(info)
        _purge_no_native_revert(info)
        if info["location"]["directory"] != directory:
            raise FixedError(PURGE_PROJECT_SCOPE)
        ident = info["id"]
        order = (info["time"]["updated"], ident)
        if (
            ident in seen
            or ident not in expected
            or (last is not None and order <= last)
        ):
            raise FixedError(PURGE_INVENTORY)
        digest, size = _purge_native_metadata(info)
        metadata_size += size
        if metadata_size > _PURGE_METADATA_TOTAL_BYTES:
            raise FixedError(PURGE_METADATA_LIMIT)
        if digest != expected[ident]:
            raise FixedError(PURGE_METADATA_PROJECTION)
        last = order
        seen.add(ident)
        values.append(
            {
                "id": ident,
                "metadataDigest": digest,
                "transcriptDigest": transcripts[ident],
                "location": {"directory": directory},
                "time": {
                    key: info["time"][key]
                    for key in ("updated", "archived")
                    if key in info["time"]
                },
                **({"parentID": info["parentID"]} if "parentID" in info else {}),
            }
        )
    if seen != expected.keys():
        raise FixedError(PURGE_INVENTORY)
    return {"scope": PURGE_INVENTORY_SCOPE, "sessions": values}


def checked_export(request, ident, expected, deadline, *, transcript):
    # Native-to-native equality cannot detect a shared omission.
    encoded = quote(ident, safe="")
    listed = _Transcript(ident)
    for item in _pages(
        request,
        "/api/session/" + encoded + "/message?limit=100",
        deadline,
        _PURGE_EXPORT_BODY_BYTES,
        PURGE_TRANSCRIPT_PROJECTION,
    ):
        listed.append(item)
    if listed.digest.hexdigest() != transcript:
        raise FixedError(PURGE_TRANSCRIPT_PROJECTION)
    response = request(
        "GET",
        "/api/experimental/session/" + encoded + "/export",
        deadline=deadline,
        max_body=_PURGE_EXPORT_BODY_BYTES,
        decode=_purge_decode_json,
    )
    if (
        type(response) is not dict
        or set(response) != {"data"}
        or type(response["data"]) is not dict
    ):
        raise FixedError(PURGE_TRANSCRIPT_PROJECTION)
    exported = response["data"]
    info = exported.get("info")
    _purge_no_native_revert(info)
    if info.get("id") != ident:
        raise FixedError(PURGE_INVENTORY)
    if _purge_native_metadata(info)[0] != expected:
        raise FixedError(PURGE_METADATA_PROJECTION)
    if (
        INTERRUPTED in exported
        or transcript_signature(ident, exported.get("messages")) != transcript
    ):
        raise FixedError(PURGE_TRANSCRIPT_PROJECTION)
    return exported
