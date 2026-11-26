"""Shipped guarded-purge supplement, loaded with the bridge's checked JSON helpers.

Not a standalone worker or an import dependency of ordinary native entrypoints.
"""

import hashlib
import re
from urllib.parse import quote


# Audited on stock 2.4.0/2.4.1/2.4.2 (the latter is not enabled):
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
            # Do not qualify any media or alternative content projections here.
            if type(item.get("text")) is not str or item.get("files", []) != []:
                raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        elif kind == "assistant":
            content = item.get("content")
            if (
                not _number(when.get("completed"))
                or "snapshot" in item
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
                    call, state = part.get("id"), part.get("state")
                    if (
                        type(call) is not str
                        or not 1 <= len(call) <= 256
                        or call in calls
                        or type(state) is not dict
                        or state.get("status") != "completed"
                        or type(state.get("content")) is not list
                        or not state["content"]
                        or any(
                            type(output) is not dict
                            or output.get("type") != "text"
                            or type(output.get("text")) is not str
                            for output in state["content"]
                        )
                    ):
                        raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
                    calls.add(call)
                else:
                    raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        else:
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        try:
            # Reuse the type-sensitive canonical JSON and depth/node bounds.
            digest, size = _purge_metadata_signature(item)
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
    for table, layout in _LAYOUTS.items():
        if connection.execute(
            "SELECT type FROM sqlite_master WHERE name=?", (table,)
        ).fetchall() != [("table",)] or [
            (row[1], row[2].upper(), row[3], row[5], row[6])
            for row in connection.execute(f"PRAGMA table_xinfo('{table}')")
        ] != [(*field, 0) for field in layout]:
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)

    total = 0

    def read_rows(table, columns, order, count, scope, params):
        nonlocal total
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
            f"SELECT 1 FROM {table} WHERE ({scope}) AND ({' OR '.join(invalid)}) LIMIT 1",
            params,
        ).fetchone():
            raise FixedError(PURGE_TRANSCRIPT_SCHEMA)
        if connection.execute(
            f"SELECT 1 FROM {table} WHERE ({scope}) AND length(CAST(data AS BLOB)) > ? LIMIT 1",
            (*params, _PURGE_TRANSCRIPT_ROW_BYTES),
        ).fetchone():
            raise FixedError(PURGE_TRANSCRIPT_LIMIT)
        for index, row in enumerate(
            connection.execute(
                f"SELECT {columns}, CAST(data AS BLOB) FROM {table} WHERE {scope} "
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
            "(SELECT id FROM session_message WHERE session_id = ? COLLATE BINARY)"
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
