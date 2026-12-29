"""Read-only, plain-text Studio projection of one private native conversation.

No HTTP handler. A trusted caller must hold the verified workspace owner/client
lease and independently authorize the browser and exact selected session.
"""

import base64
from hashlib import sha256
import hmac
from http.client import HTTPConnection, HTTPException
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import select
import signal
import subprocess
import sys
import time
import unicodedata
from urllib.parse import urlencode

NATIVE_VERSION = "2.4.1"
_CANONICAL_STUDIO_V2 = re.compile(r"2\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")


def _is_studio_version(version):
    if type(version) is not str:
        return False
    m = _CANONICAL_STUDIO_V2.fullmatch(version)
    return m is not None and (2, int(m.group(1)), int(m.group(2))) >= (2, 0, 0)


PAGE_SIZE = 24
MAX_PAGES = 3
MAX_NATIVE_BYTES = 24 * 1024 * 1024
MAX_REPLY_BYTES = 8 * 1024 * 1024
LIVE_MAX_NATIVE_BYTES = 64 * 1024 * 1024
LIVE_MAX_REPLY_BYTES = 48 * 1024 * 1024
MAX_OUTPUT_BYTES = 512 * 1024
MAX_TITLE_BYTES = 256
MAX_TEXT_BYTES = 4096
LIVE_MAX_TEXT_BYTES = 128 * 1024
LIVE_INBOX_BYTES = LIVE_MAX_REPLY_BYTES
LIVE_QUEUE_ROWS = 32
MAX_PARTS = 512
WORKER_TIMEOUT = 12
HOST_TIMEOUT = 14

_MANAGED_ARG = "--managed-read"
_START_READ = b"R"
_READ_READY = b"Y"
_READ_REFUSED = b"N"
_HISTORY_CURSOR_DOMAIN = b"oc-box/studio/history-cursor/v1\0"

_BASE_MESSAGE = {"id", "type", "time", "metadata"}
_MESSAGE_FIELDS = {
    "user": {"text", "files", "agents", "skills"},
    "assistant": {
        "agent",
        "model",
        "content",
        "snapshot",
        "finish",
        "rawFinish",
        "native",
        "cost",
        "tokens",
        "error",
        "retry",
        "credentialID",
    },
    "agent-switched": {"agent", "previous"},
    "model-switched": {"model", "previous"},
    "system": {"text", "description"},
    "synthetic": {"text", "description"},
    "skill": {"skill", "name", "text"},
    "shell": {"shellID", "command", "status", "exit", "output"},
    "compaction": {
        "status",
        "reason",
        "summary",
        "model",
        "native",
        "error",
        "cost",
        "tokens",
        "credentialID",
    },
    "idle": {"outcome", "error"},
}
_ASSISTANT_FIELDS = {
    "text": {"type", "text", "native"},
    "reasoning": {"type", "text", "native", "time"},
    "tool": {"type", "id", "name", "executed", "native", "state", "time"},
}
_USER_ATTACHMENTS = {
    "files": {
        "data",
        "mime",
        "source",
        "name",
        "description",
        "mention",
        "uri",
        "bytes",
        "width",
        "height",
    },
    "agents": {"name", "mention"},
    "skills": {"id", "name", "text", "mention"},
}
_TOOL_STATE_FIELDS = {
    "streaming": {"status", "input"},
    "running": {"status", "input", "metadata", "data"},
    "completed": {"status", "input", "metadata", "content"},
    "error": {"status", "input", "error", "metadata", "content"},
}


class ConversationError(ValueError):
    """Fixed refusal; never include transcript, endpoint, path or credentials."""

    def __init__(self):
        super().__init__("The Studio conversation could not be verified.")


def _refuse():
    raise ConversationError() from None


def _session_id(value):
    return isinstance(value, str) and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", value)


def _message_id(value):
    return isinstance(value, str) and re.fullmatch(r"msg_[A-Za-z0-9_-]{1,124}", value)


def _directory(value):
    if (
        not isinstance(value, str)
        or not 1 < len(value) <= 4096
        or not value.startswith("/")
        or value.startswith("//")
        or str(path := PurePosixPath(value)) != value
        or ".." in path.parts
        or len(value.encode("utf-8")) > 4096
        or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in value)
    ):
        _refuse()
    return value


def _endpoint(value):
    match = (
        re.fullmatch(r"(http://127\.0\.0\.1:([1-9][0-9]{0,4}))/?", value)
        if isinstance(value, str)
        else None
    )
    if match is None or int(match[2]) > 65535:
        _refuse()
    return match[1], int(match[2])


def _timestamp(value):
    return type(value) in (int, float) and 0 <= value <= 2**53 - 1


def _json(payload):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            _refuse()
        return result

    def finite(value):
        result = float(value)
        if not math.isfinite(result):
            _refuse()
        return result

    return json.loads(
        payload.decode("utf-8"),
        object_pairs_hook=unique,
        parse_constant=lambda _: _refuse(),
        parse_float=finite,
    )


def _data(reply):
    if not isinstance(reply, dict) or set(reply) != {"data"}:
        _refuse()
    return reply["data"]


def _snapshot(
    fetch,
    origin,
    directory,
    route,
    ident,
    expected_version=NATIVE_VERSION,
    *,
    live_attached=False,
):
    info = fetch("/api/info")
    if (
        not isinstance(info, dict)
        or not _is_studio_version(expected_version)
        or info.get("version") != expected_version
        or info.get("urls") != [origin]
        or type(pid := info.get("pid")) is not int
        or not 0 < pid <= 2**53 - 1
    ):
        _refuse()
    location = fetch("/api/location")
    if (
        not isinstance(location, dict)
        or location.get("directory") != directory
        or not isinstance(project := location.get("project"), dict)
        or not isinstance(project_id := project.get("id"), str)
        or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", project_id) is None
    ):
        _refuse()
    if project_id == "global" and project.get("directory") == "/":
        project_dir = "/"
        canonical = (
            "/"
            if project.get("canonical") == "/"
            else _directory(project.get("canonical"))
        )
        subpath = None
    else:
        project_dir = _directory(project.get("directory"))
        canonical = _directory(project.get("canonical"))
        path = PurePosixPath(directory)
        if not path.is_relative_to(project_dir):
            _refuse()
        relative = path.relative_to(project_dir)
        subpath = None if relative == PurePosixPath(".") else str(relative)
    session = _data(fetch(route))
    if (
        not isinstance(session, dict)
        or session.get("id") != ident
        or (
            not live_attached
            and (
                session.get("location") != {"directory": directory}
                or session.get("projectID") != project_id
                or session.get("subpath") != subpath
                or "revert" in session
                or "fork" in session
            )
        )
        or not isinstance(times := session.get("time"), dict)
        or not all(_timestamp(times.get(key)) for key in ("created", "updated"))
        or (
            "parentID" in session
            and (not _session_id(session["parentID"]) or session["parentID"] == ident)
        )
    ):
        _refuse()
    return (pid, project_dir, canonical, project_id, session)


def _cursor(value):
    if value is not None and (
        not isinstance(value, str)
        or re.fullmatch(r"[A-Za-z0-9_-]{1,1024}", value) is None
    ):
        _refuse()
    return value


def _seal_history_cursor(key, ident, cursor, before=None):
    body = json.dumps([ident, cursor, before], separators=(",", ":")).encode("ascii")
    tag = hmac.digest(key, _HISTORY_CURSOR_DOMAIN + body, "sha256")
    return base64.urlsafe_b64encode(tag + body).rstrip(b"=").decode("ascii")


def _open_history_cursor(key, ident, token):
    if (
        key is None
        or type(token) is not str
        or re.fullmatch(r"[A-Za-z0-9_-]{1,2048}", token) is None
    ):
        _refuse()
    try:
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    except ValueError:
        _refuse()
    tag, body = raw[:32], raw[32:]
    if not hmac.compare_digest(
        tag, hmac.digest(key, _HISTORY_CURSOR_DOMAIN + body, "sha256")
    ):
        _refuse()
    session, cursor, before = _json(body)
    if session != ident or (before is not None and not _message_id(before)):
        _refuse()
    return _cursor(cursor), before


def _page(reply, limit):
    if (
        not isinstance(reply, dict)
        or set(reply) != {"data", "cursor"}
        or not isinstance(items := reply["data"], list)
        or len(items) > limit
        or not isinstance(cursors := reply["cursor"], dict)
        or set(cursors) != {"next", "previous"}
    ):
        _refuse()
    previous, following = _cursor(cursors["previous"]), _cursor(cursors["next"])
    if (not items and (previous is not None or following is not None)) or (
        following is not None and following == previous
    ):
        _refuse()
    return items, following


def _require_unmoved(fetch, messages_route):
    # Check the whole history via native's type filter, not just the visible
    # window. Even moved-away-and-back sessions can contain foreign messages.
    items, _ = _page(
        fetch(messages_route + "?limit=1&order=desc&type=location-switched"), 1
    )
    if items:
        _refuse()


def _plain(value, limit, hidden, *, multiline=False):
    if not isinstance(value, str) or any(secret in value for secret in hidden):
        _refuse()
    value.encode("utf-8")  # Do not silently drop malformed escaped surrogates.
    if multiline:
        value = value.replace("\r\n", "\n").replace("\r", "\n")
    value = "".join(
        char
        if (multiline and char in "\t\n")
        or (unicodedata.category(char) not in {"Cc", "Cf", "Cs", "Zl", "Zp"})
        else ("" if multiline else " ")
        for char in value
    )
    # Removing a control character must not accidentally reconstruct a secret.
    if any(secret in value for secret in hidden):
        _refuse()
    encoded = value.encode("utf-8")
    return encoded[:limit].decode("utf-8", "ignore"), len(encoded) > limit


def _queued_prompts(raw, session, hidden):
    value = _data(_json(raw))
    if type(value) is not list or len(value) > 1024:
        _refuse()
    seen = set()
    count = 0
    items = []
    encoder = json.JSONEncoder(
        sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    for row in value:
        if (
            type(row) is not dict
            or row.get("sessionID") != session
            or not _message_id(ident := row.get("id"))
            or ident in seen
            or any(secret in ident for secret in hidden)
            or row.get("type") not in ("user", "synthetic", "compaction", "move")
            or row.get("delivery") not in ("queue", "steer")
        ):
            _refuse()
        seen.add(ident)
        if row["type"] != "user" or row["delivery"] != "queue":
            continue
        count += 1
        if len(items) == LIVE_QUEUE_ROWS:
            continue
        payload = row.get("payload")
        times = row.get("time")
        if (
            type(payload) is not dict
            or type(text := payload.get("text")) is not str
            or type(times) is not dict
            or not _timestamp(times.get("created"))
        ):
            _refuse()
        shown, clipped = _plain(text, MAX_TEXT_BYTES, hidden, multiline=True)
        trimmed = text.strip()
        undoable = (
            not clipped
            and shown == text
            and bool(trimmed)
            and not trimmed.startswith("/")
            and not (
                trimmed.startswith("!") and "\n" not in trimmed and len(trimmed) > 1
            )
            and payload.keys() <= {"text", "files", "agents", "skills", "metadata"}
            and all(payload.get(key, []) == [] for key in ("files", "agents", "skills"))
            and payload.get("metadata", {}) == {}
        )
        digest = sha256()
        for chunk in encoder.iterencode(row):
            digest.update(chunk.encode("utf-8"))
        items.append(
            {
                "id": ident,
                "revision": digest.hexdigest(),
                "text": shown,
                "truncated": clipped,
                "undoable": undoable,
            }
        )
    return {
        "sessionID": session,
        "count": count,
        "items": items,
        "large": len(raw) > 2 * 1024 * 1024,
    }


def _queue_action(text, session):
    value = _json(text.encode("utf-8"))
    if (
        type(value) is not dict
        or value.keys() != {"sessionID", "id", "revision", "action"}
        or value["sessionID"] != session
        or not _message_id(value["id"])
        or type(value["revision"]) is not str
        or re.fullmatch(r"[0-9a-f]{64}", value["revision"]) is None
        or value["action"] not in ("steer", "delete", "undo")
    ):
        _refuse()
    return value["id"], value["revision"], value["action"]


def _check_tool(part):
    state = part.get("state")
    if (
        not isinstance(part.get("id"), str)
        or not isinstance(part.get("name"), str)
        or not isinstance(state, dict)
        or not isinstance(status := state.get("status"), str)
        or status not in _TOOL_STATE_FIELDS
        or not state.keys() <= _TOOL_STATE_FIELDS[status]
    ):
        _refuse()
    if "content" not in state:
        if status == "completed":
            _refuse()
        return
    items = state["content"]
    if not isinstance(items, list) or len(items) > MAX_PARTS:
        _refuse()
    for item in items:
        if not isinstance(item, dict):
            _refuse()
        if item.get("type") == "text":
            if set(item) != {"type", "text"} or not isinstance(item["text"], str):
                _refuse()
        elif item.get("type") == "file":
            if (
                not item.keys() <= {"type", "uri", "mime", "name"}
                or not isinstance(item.get("uri"), str)
                or not isinstance(item.get("mime"), str)
            ):
                _refuse()
        else:
            _refuse()


def _project_message(raw, seen, hidden):
    if (
        not isinstance(raw, dict)
        or not _message_id(ident := raw.get("id"))
        or ident in seen
        or not isinstance(kind := raw.get("type"), str)
        or kind not in _MESSAGE_FIELDS
        or not raw.keys() <= _BASE_MESSAGE | _MESSAGE_FIELDS[kind]
        or (
            "credentialID" in raw
            and (
                type(credential := raw["credentialID"]) is not str
                or not credential.isprintable()
                or not 1 <= len(credential.encode("utf-8")) <= 256
            )
        )
        or not isinstance(times := raw.get("time"), dict)
        or not _timestamp(times.get("created"))
    ):
        _refuse()
    seen.add(ident)
    if kind == "user":
        for key, fields in _USER_ATTACHMENTS.items():
            if key in raw and (
                not isinstance(items := raw[key], list)
                or len(items) > MAX_PARTS
                or not all(
                    isinstance(item, dict) and item.keys() <= fields for item in items
                )
            ):
                _refuse()
        text = raw.get("text")
    elif kind == "assistant":
        if not isinstance(parts := raw.get("content"), list) or len(parts) > MAX_PARTS:
            _refuse()
        text_parts = []
        for part in parts:
            if (
                not isinstance(part, dict)
                or not isinstance(part_kind := part.get("type"), str)
                or part_kind not in _ASSISTANT_FIELDS
                or not part.keys() <= _ASSISTANT_FIELDS[part_kind]
            ):
                _refuse()
            if part_kind == "tool":
                _check_tool(part)
            elif not isinstance(part_text := part.get("text"), str):
                _refuse()
            elif part_kind == "text":
                text_parts.append(part_text)
        text = "\n\n".join(text_parts)
    else:
        return None
    text, clipped = _plain(text, MAX_TEXT_BYTES, hidden, multiline=True)
    if any(secret in ident for secret in hidden):
        _refuse()
    if not text.strip():
        return None
    return {"id": ident, "role": kind, "text": text, "truncated": clipped}


def _snapshot_scope(snapshot):
    pid, project_dir, canonical, project_id, session = snapshot
    return (
        pid,
        project_dir,
        canonical,
        project_id,
        session.get("id"),
        session.get("location"),
        session.get("projectID"),
        session.get("subpath"),
        session.get("parentID"),
        session.get("title"),
        "revert" in session,
        "fork" in session,
    )


def _answered_questions(part, hidden):
    state = part.get("state")
    if (
        part.get("type") != "tool"
        or part.get("name") != "question"
        or not isinstance(state, dict)
        or state.get("status") != "completed"
    ):
        return []
    inputs, metadata = state.get("input"), state.get("metadata")
    if not isinstance(inputs, dict) or not isinstance(metadata, dict):
        return []
    questions, answers = inputs.get("questions"), metadata.get("answers")
    if (
        not isinstance(questions, list)
        or not isinstance(answers, list)
        or len(questions) != len(answers)
    ):
        return []
    rows = []
    for question, selected in zip(questions[:16], answers[:16]):
        if (
            not isinstance(question, dict)
            or not isinstance(selected, list)
            or not isinstance(prompt := question.get("question"), str)
            or not prompt.strip()
            or any(not isinstance(value, str) for value in selected[:16])
        ):
            continue
        try:
            clean, _ = _plain(prompt, 2048, hidden, multiline=True)
            answer, _ = _plain(", ".join(selected[:16]), 2048, hidden, multiline=True)
            if clean.strip():
                rows.append({"question": clean, "answer": answer})
        except (ConversationError, UnicodeError):
            continue
    return rows


def _project_live_message(raw, seen, hidden, *, text_only=False):
    """Project verified user/assistant text on a live attached Studio workspace."""
    if (
        not isinstance(raw, dict)
        or not _message_id(ident := raw.get("id"))
        or ident in seen
        or not isinstance(kind := raw.get("type"), str)
        or not isinstance(times := raw.get("time"), dict)
        or not _timestamp(times.get("created"))
    ):
        _refuse()
    seen.add(ident)
    files_meta = []
    blocks = []
    clipped = False
    if kind == "user":
        text = raw.get("text")
        if text is None:
            text = ""
        if not isinstance(text, str):
            return None
        raw_files = raw.get("files")
        if not text_only and isinstance(raw_files, list):
            for item in raw_files[:16]:
                if not isinstance(item, dict):
                    continue
                fname, _ = _plain(
                    str(item.get("name") or item.get("filename") or "attachment"),
                    128,
                    hidden,
                )
                fmime, _ = _plain(
                    str(item.get("mime") or ""),
                    64,
                    hidden,
                )
                if fname.strip():
                    files_meta.append({"name": fname.strip(), "mime": fmime.strip()})
    elif kind == "assistant":
        parts = raw.get("content")
        if not isinstance(parts, list):
            return None
        text_parts = []
        remaining = LIVE_MAX_TEXT_BYTES
        for part in parts[:MAX_PARTS]:
            if not isinstance(part, dict):
                continue
            if part.get("type") == "text" and isinstance(part.get("text"), str):
                text_parts.append(part["text"])
                continue
            questions = [] if text_only else _answered_questions(part, hidden)
            if not questions:
                continue
            if text_parts:
                segment, shortened = _plain(
                    "\n\n".join(text_parts), remaining, hidden, multiline=True
                )
                remaining -= len(segment.encode())
                clipped |= shortened
                if segment.strip():
                    blocks.append({"text": segment})
                text_parts.clear()
            for question in questions:
                size = sum(len(value.encode()) for value in question.values())
                if size > remaining or len(blocks) >= 31:
                    clipped = True
                    break
                remaining -= size
                blocks.append(question)
            if len(blocks) >= 31:
                clipped = True
                break
        text = "\n\n".join(text_parts)
        if blocks:
            segment, shortened = _plain(text, remaining, hidden, multiline=True)
            clipped |= shortened
            if segment.strip():
                blocks.append({"text": segment})
            text = ""
    elif kind == "shell" and not text_only:
        cmd = raw.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return None
        status_str = raw.get("status") if isinstance(raw.get("status"), str) else ""
        exit_code = raw.get("exit")
        meta = (
            f"exit {exit_code}"
            if type(exit_code) is int
            else status_str
            if status_str
            else "shell"
        )
        safe_cmd = cmd.strip().replace("`", "'").replace("\n", " ")
        out = raw.get("output") if isinstance(raw.get("output"), str) else ""
        longest_ticks = max(
            (len(m.group(0)) for m in re.finditer(r"`+", out)),
            default=2,
        )
        fence = "`" * max(3, longest_ticks + 1)
        header = f"**Shell** (`{meta}`): `$ {safe_cmd}`"
        text = (
            f"{header}\n\n{fence}text\n{out.rstrip()}\n{fence}"
            if out.strip()
            else header
        )
        kind = "assistant"
    else:
        return None
    text_limit = MAX_TEXT_BYTES if text_only else LIVE_MAX_TEXT_BYTES
    text, shortened = _plain(text, text_limit, hidden, multiline=True)
    if any(secret in ident for secret in hidden):
        _refuse()
    if not text.strip() and not files_meta and not blocks:
        return None
    row = {
        "id": ident,
        "role": kind,
        "text": text,
        "truncated": clipped or shortened,
    }
    if text_only:
        return row
    row["created"] = times["created"]
    if _timestamp(times.get("completed")):
        row["completed"] = times["completed"]
    if files_meta:
        row["files"] = files_meta
    if blocks:
        row["blocks"] = blocks
    return row


def _job_is_live_running(job, session_id, active_sessions):
    """Return True only if an OpenCode job is genuinely running for `session_id`."""
    if not isinstance(job, dict) or job.get("status") != "running":
        return False
    job_sid = job.get("sessionID")
    if isinstance(job_sid, str) and job_sid and job_sid != session_id:
        return False
    if job.get("kind") == "subagent":
        if not isinstance(active_sessions, dict) or not active_sessions:
            return False
        child_sid = None
        for key in ("childSessionID", "child_session_id"):
            val = job.get(key)
            if isinstance(val, str) and val:
                child_sid = val
                break
        if child_sid is None:
            rec = job.get("recovery")
            if isinstance(rec, dict) and isinstance(rec.get("childSessionID"), str):
                child_sid = rec["childSessionID"]
        if child_sid is None:
            meta = job.get("metadata")
            if isinstance(meta, dict) and isinstance(meta.get("sessionID"), str):
                child_sid = meta["sessionID"]
        if child_sid is None:
            jid = job.get("id")
            if isinstance(jid, str) and jid.startswith("ses"):
                child_sid = jid
        if child_sid is not None:
            return child_sid in active_sessions
        # Subagent job with no identifiable child ID cannot be verified as active
        # unless at least one non-parent session is actively running.
        return any(k != session_id for k in active_sessions)
    return True


_QUESTION_ID = re.compile(r"frm_[A-Za-z0-9_-]{1,120}")
_QUESTION_LIMIT = 48 * 1024


def _questions(fetch, route, session, hidden):
    rows = _data(fetch(route + "/form"))
    if type(rows) is not list:
        _refuse()
    if len(rows) > 16:
        return {"items": [], "more": True}
    items = []
    more = False
    seen = set()
    for row in rows:
        if (
            type(row) is not dict
            or row.get("sessionID") != session
            or type(ident := row.get("id")) is not str
            or not _QUESTION_ID.fullmatch(ident)
            or any(secret in ident for secret in hidden)
            or ident in seen
        ):
            _refuse()
        seen.add(ident)
        metadata = row.get("metadata")
        if type(metadata) is not dict or metadata.get("kind") != "question":
            continue
        try:
            fields = _question_fields(row.get("fields"), hidden)
        except (ConversationError, UnicodeError):
            more = True
            continue
        item = {"id": ident, "fields": fields}
        if (
            len(json.dumps([*items, item], ensure_ascii=False).encode())
            > _QUESTION_LIMIT
        ):
            more = True
            continue
        items.append(item)
    return {"items": items, "more": more}


def _question_fields(fields, hidden):
    if type(fields) is not list or not 1 <= len(fields) <= 16:
        _refuse()
    projected = []
    for index, field in enumerate(fields):
        if (
            type(field) is not dict
            or set(field) - {"type", "key", "title", "description", "options", "custom"}
            or field.get("key") != f"q{index}"
            or field.get("type") not in ("string", "multiselect")
            or type(field.get("custom")) is not bool
            or type(options := field.get("options")) is not list
            or len(options) > 32
        ):
            _refuse()
        choices = []
        values = set()
        for option in options:
            if (
                type(option) is not dict
                or type(value := option.get("value")) is not str
            ):
                _refuse()
            clean, clipped = _plain(value, 512, hidden)
            if not clean or clean != value or clipped or value in values:
                _refuse()
            values.add(value)
            choices.append(
                {
                    "value": value,
                    "label": _plain(option.get("label"), 512, hidden)[0],
                    "description": _plain(
                        option.get("description", ""), 768, hidden, multiline=True
                    )[0],
                }
            )
        projected.append(
            {
                "key": field["key"],
                "title": _plain(field.get("title", ""), 256, hidden)[0],
                "description": _plain(
                    field.get("description"), 4096, hidden, multiline=True
                )[0],
                "multiple": field["type"] == "multiselect",
                "custom": field["custom"],
                "options": choices,
            }
        )
    return projected


def _question_write(text, peer, route, session, hidden):
    payload = _json(text.encode())
    if (
        type(payload) is not dict
        or payload.keys() not in ({"sessionID", "id"}, {"sessionID", "id", "answer"})
        or payload["sessionID"] != session
        or type(ident := payload["id"]) is not str
        or not _QUESTION_ID.fullmatch(ident)
    ):
        _refuse()
    questions = _questions(
        lambda path: peer.query(path, limit=64 * 1024), route, session, hidden
    )
    form = next((item for item in questions["items"] if item["id"] == ident), None)
    if form is None:
        _refuse()
    target = f"{route}/form/{ident}"
    if "answer" not in payload:
        return peer.query(target, form_write=True)
    answer = payload["answer"]
    fields = {field["key"]: field for field in form["fields"]}
    if type(answer) is not dict or not answer.keys() <= fields.keys():
        _refuse()
    for key, value in answer.items():
        field = fields[key]
        if field["multiple"] and type(value) is not list:
            _refuse()
        if not field["multiple"] and type(value) is not str:
            _refuse()
        values = value if field["multiple"] else [value]
        options = {option["value"] for option in field["options"]}
        if len(values) > len(options) + 1 or any(
            type(item) is not str
            or not item
            or len(item.encode()) > 1024
            or any(ord(char) < 32 or ord(char) == 127 for char in item)
            or (not field["custom"] and item not in options)
            for item in values
        ):
            _refuse()
        if len(set(values)) != len(values) or len(set(values) - options) > int(
            field["custom"]
        ):
            _refuse()
    return peer.query(
        target + "/reply", body=json.dumps({"answer": answer}).encode(), form_write=True
    )


def _conversation(
    request,
    origin,
    directory,
    ident,
    hidden,
    expected_version=NATIVE_VERSION,
    *,
    live_attached=False,
    attached_text_only=False,
    live_questions=False,
    history_key=None,
    earlier=None,
):
    if not _session_id(ident) or any(secret in ident for secret in hidden):
        _refuse()
    # Restricted Studio can use the attached transport, but its renderer only
    # accepts the bounded text projection (no timestamps or rich live activity).
    rich_live = live_attached and not attached_text_only
    if (history_key is not None or earlier is not None) and not rich_live:
        _refuse()
    cursor, boundary = (
        _open_history_cursor(history_key, ident, earlier)
        if earlier is not None
        else (None, None)
    )
    remaining = LIVE_MAX_NATIVE_BYTES if live_attached else MAX_NATIVE_BYTES
    reply_cap = LIVE_MAX_REPLY_BYTES if live_attached else MAX_REPLY_BYTES

    def fetch(path):
        nonlocal remaining
        limit = min(reply_cap, remaining)
        if limit <= 0:
            _refuse()
        payload = request(path, limit)
        if not isinstance(payload, bytes) or not 0 < len(payload) <= limit:
            _refuse()
        remaining -= len(payload)
        return _json(payload)

    route = "/api/session/" + ident
    messages = route + "/message"
    before = _snapshot(
        fetch,
        origin,
        directory,
        route,
        ident,
        expected_version=expected_version,
        live_attached=live_attached,
    )
    if not live_attached:
        _require_unmoved(fetch, messages)
    raw_title = before[-1].get("title")
    title, _ = _plain(
        ident if raw_title is None else raw_title, MAX_TITLE_BYTES, hidden
    )
    rows, seen = [], set()
    cursors = {cursor} if cursor is not None else set()
    page_origins = {}
    active_tools = []
    has_live_reasoning = False
    has_live_text = False
    saw_newest_turn = False
    for page_idx in range(MAX_PAGES):
        page_cursor = cursor
        query = {"limit": PAGE_SIZE}
        query.update({"order": "desc"} if cursor is None else {"cursor": cursor})
        items, cursor = _page(fetch(messages + "?" + urlencode(query)), PAGE_SIZE)
        if (
            history_key is not None
            and cursor is not None
            and any(secret in cursor for secret in hidden)
        ):
            _refuse()
        for raw in items:
            if boundary is not None:
                if type(raw) is dict and raw.get("id") == boundary:
                    seen.add(boundary)
                    boundary = None
                # The boundary is already drawn; only return older entries.
                continue
            if (
                rich_live
                and earlier is None
                and page_idx == 0
                and not saw_newest_turn
                and isinstance(raw, dict)
            ):
                rkind = raw.get("type")
                if rkind == "idle":
                    saw_newest_turn = True
                elif rkind == "assistant":
                    saw_newest_turn = True
                    parts = raw.get("content")
                    if isinstance(parts, list):
                        for part in parts[:MAX_PARTS]:
                            if not isinstance(part, dict):
                                continue
                            pkind = part.get("type")
                            if pkind == "tool":
                                st = part.get("state")
                                if isinstance(st, dict) and st.get("status") in (
                                    "streaming",
                                    "running",
                                ):
                                    tname = part.get("name")
                                    if isinstance(tname, str) and tname.strip():
                                        clean_name, _ = _plain(
                                            tname.strip(), 48, hidden
                                        )
                                        if (
                                            clean_name
                                            and clean_name not in active_tools
                                            and len(active_tools) < 4
                                        ):
                                            active_tools.append(clean_name)
                            elif pkind == "reasoning":
                                has_live_reasoning = True
                            elif (
                                pkind == "text"
                                and isinstance(part.get("text"), str)
                                and part["text"].strip()
                            ):
                                has_live_text = True
            row = (
                _project_live_message(raw, seen, hidden, text_only=attached_text_only)
                if live_attached
                else _project_message(raw, seen, hidden)
            )
            if row is not None:
                if not live_attached:
                    # List rows do not echo the session ID. Cross-check each row
                    # that will be disclosed via the native session+message route.
                    if _data(fetch(messages + "/" + row["id"])) != raw:
                        _refuse()
                rows.append(row)
                if history_key is not None:
                    page_origins[row["id"]] = page_cursor
        if cursor is None:
            break
        if cursor in cursors:
            _refuse()
        cursors.add(cursor)
    if boundary is not None:
        _refuse()
    if not live_attached:
        _require_unmoved(fetch, messages)
    after = _snapshot(
        fetch,
        origin,
        directory,
        route,
        ident,
        expected_version=expected_version,
        live_attached=live_attached,
    )
    if _snapshot_scope(after) != _snapshot_scope(before):
        _refuse()
    ordered = rows[::-1]  # Native's descending walk, presented oldest first.
    has_earlier = cursor is not None
    result = {
        "sessionID": ident,
        "title": title.strip() or ident,
        "messages": ordered,
        "hasEarlier": has_earlier,
    }
    if rich_live and earlier is None:
        revert_raw = after[-1].get("revert")
        if isinstance(revert_raw, dict) and _message_id(revert_raw.get("messageID")):
            result["revert"] = {"messageID": revert_raw["messageID"]}
        # Best-effort live activity signal strictly AFTER required snapshot checks
        # so an unavailable optional endpoint never aborts transcript reads.
        running = False
        active_state_type = ""
        active_map = {}
        running_jobs = 0
        try:
            raw_active = _data(fetch("/api/session/active"))
            if isinstance(raw_active, dict):
                active_map = raw_active
                if ident in raw_active:
                    running = True
                    entry = raw_active.get(ident)
                    if isinstance(entry, dict) and isinstance(entry.get("type"), str):
                        active_state_type = entry["type"].strip().lower()
        except Exception:
            pass
        try:
            raw_jobs = _data(
                fetch("/api/experimental/job?" + urlencode({"sessionID": ident}))
            )
            if isinstance(raw_jobs, list):
                running_jobs = sum(
                    1
                    for j in raw_jobs[:64]
                    if _job_is_live_running(j, ident, active_map)
                )
        except Exception:
            pass
        if not running:
            active_tools = []
        if running or active_tools or running_jobs > 0:
            if active_tools:
                phase = "tool"
                shown = ", ".join(active_tools[:2])
                more = f" (+{len(active_tools) - 2})" if len(active_tools) > 2 else ""
                label = f"Running {shown}{more}…"
            elif active_state_type == "retry":
                phase = "retrying"
                label = "Retrying request…"
            elif running and (has_live_reasoning or not has_live_text):
                phase = "thinking"
                label = "Thinking…"
            elif running:
                phase = "responding"
                label = "Responding…"
            else:
                phase = "jobs"
                noun = "task" if running_jobs == 1 else "tasks"
                label = f"{running_jobs} background {noun} running…"
            result["activity"] = {
                "running": running,
                "phase": phase,
                "label": label,
                "tools": active_tools,
                "jobs": running_jobs,
            }
        if live_questions:
            try:
                result["questions"] = _questions(
                    lambda path: _json(request(path, 64 * 1024)), route, ident, hidden
                )
            except Exception:
                # Optional endpoint; an unavailable read cannot erase the
                # transcript or authorize a form action.
                pass
    if history_key is not None and cursor is not None:
        result["earlier"] = _seal_history_cursor(history_key, ident, cursor)
    if live_attached:
        # Leave room for client-side projection normalization.
        output_limit = (
            MAX_OUTPUT_BYTES - 128 if history_key is not None else MAX_OUTPUT_BYTES
        )
        while (
            len(
                json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode(
                    "utf-8"
                )
            )
            > output_limit
            and ordered
        ):
            ordered.pop(0)
            result["hasEarlier"] = True
            if history_key is not None:
                if not ordered:
                    _refuse()
                # Resume within the trimmed page, rather than skipping it.
                oldest = ordered[0]["id"]
                result["earlier"] = _seal_history_cursor(
                    history_key, ident, page_origins[oldest], oldest
                )
    return result


def _request(port, authorization, path, budget):
    # Direct HTTPConnection cannot follow a redirect or use ambient proxies.
    connection = HTTPConnection("127.0.0.1", port, timeout=WORKER_TIMEOUT)
    try:
        connection.request(
            "GET",
            path,
            headers={
                "Authorization": authorization,
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        with connection.getresponse() as response:
            sizes = response.headers.get_all("Content-Length", ())
            if (
                response.status != 200
                or response.headers.get_content_type() != "application/json"
                or len(response.headers.get_all("Content-Type", ())) != 1
                or "Transfer-Encoding" in response.headers
                or response.headers.get_all("Content-Encoding", [])
                not in ([], ["identity"])
                or len(sizes) != 1
                or re.fullmatch(
                    r"[1-9][0-9]{0," + str(len(str(budget)) - 1) + r"}", sizes[0]
                )
                is None
                or not 0 < (size := int(sizes[0])) <= budget
            ):
                _refuse()
            payload = response.read(size)
            if len(payload) != size:
                _refuse()
            return payload
    finally:
        connection.close()


def _arm_worker():
    # Bound total execution, including a peer trickling HTTP headers or body.
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
    signal.setitimer(signal.ITIMER_REAL, WORKER_TIMEOUT)


def _worker_output(url, directory, ident, expected_version=NATIVE_VERSION, *, check):
    origin, port = _endpoint(url)
    if os.getcwd() != _directory(directory):
        _refuse()
    password = os.environ.pop("OPENCODE_PASSWORD", "")
    if re.fullmatch(r"[A-Za-z0-9_-]{32,256}", password) is None:
        _refuse()
    token = base64.b64encode(("opencode:" + password).encode("ascii")).decode("ascii")

    def request(path, limit):
        check()
        return _request(port, "Basic " + token, path, limit)

    value = _conversation(
        request,
        origin,
        directory,
        ident,
        (password, token),
        expected_version=expected_version,
    )
    output = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    if not 0 < len(output) <= MAX_OUTPUT_BYTES:
        _refuse()
    check()
    return output


_WORKER_ERRORS = (
    OSError,
    ValueError,
    TypeError,
    HTTPException,
    RecursionError,
    OverflowError,
)


def _worker(*arguments):
    _arm_worker()
    if arguments[:1] == (_MANAGED_ARG,):
        # A registered host may abandon startup without authorizing any
        # native GET. Thereafter EOF or extra bytes refuse further GETs.
        fd = sys.stdin.fileno()

        def check():
            if select.select([fd], [], [], 0)[0]:
                _refuse()

        try:
            if os.read(fd, 1) != _START_READ:
                _refuse()
            output = _READ_READY + _worker_output(*arguments[1:], check=check)
        except _WORKER_ERRORS:
            # A fixed terminal record for a drained but unavailable read.
            # Failure to deliver it (or hard-alarm death) is not drain proof.
            output = _READ_REFUSED
    else:
        output = _worker_output(*arguments, check=lambda: None)
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if not math.isfinite(remaining) or remaining <= 0:
        _refuse()
    return remaining


def _read_bridge(command, deadline):
    _remaining(deadline)
    process = subprocess.Popen(
        command,
        env=command.environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        payload = bytearray()
        with process.stdout as stream:
            while select.select([stream], [], [], _remaining(deadline))[0]:
                chunk = os.read(
                    stream.fileno(), min(65536, MAX_OUTPUT_BYTES + 1 - len(payload))
                )
                if not chunk:
                    break
                payload.extend(chunk)
                if len(payload) > MAX_OUTPUT_BYTES:
                    _refuse()
            else:
                _refuse()
        if not payload or process.wait(timeout=_remaining(deadline)) != 0:
            _refuse()
        return bytes(payload)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=1)


def _display_value(payload, ident, hidden):
    # Treat worker stdout as input, not a way to forward arbitrary native JSON.
    if not isinstance(payload, bytes) or not 0 < len(payload) <= MAX_OUTPUT_BYTES:
        _refuse()
    value = _json(payload)
    if (
        not isinstance(value, dict)
        or set(value) != {"sessionID", "title", "hasEarlier", "messages"}
        or value["sessionID"] != ident
        or any(secret in ident for secret in hidden)
        or type(value["hasEarlier"]) is not bool
        or not isinstance(messages := value["messages"], list)
        or len(messages) > PAGE_SIZE * MAX_PAGES
    ):
        _refuse()
    title, clipped = _plain(value["title"], MAX_TITLE_BYTES, hidden)
    if clipped or title != value["title"] or not title or title != title.strip():
        _refuse()
    seen = set()
    for row in messages:
        if (
            not isinstance(row, dict)
            or set(row) != {"id", "role", "text", "truncated"}
            or not _message_id(message_id := row["id"])
            or message_id in seen
            or any(secret in message_id for secret in hidden)
            or row["role"] not in ("user", "assistant")
            or type(row["truncated"]) is not bool
        ):
            _refuse()
        text, clipped = _plain(row["text"], MAX_TEXT_BYTES, hidden, multiline=True)
        if clipped or text != row["text"] or not text.strip():
            _refuse()
        seen.add(message_id)
    return value


def conversation(box, data, connection, ident, *, deadline=None):
    """Read the selected session under an already-held, verified private lease.

    Return only sessionID/title/messages/hasEarlier, or raise ConversationError.
    Never give this callable a browser-supplied workspace, connection or path.
    This standalone call does not confirm browser-grant drain. For a registered
    browser request use the managed bridge in web_studio_read instead.
    """
    return _read_conversation(
        box, data, connection, ident, deadline=deadline, bridge=_read_bridge
    )


def _read_conversation(
    box, data, connection, ident, *, deadline, bridge, managed=False
):
    try:
        end = time.monotonic() + HOST_TIMEOUT
        if deadline is not None:
            _remaining(deadline)
            end = min(end, deadline)
        if (
            not isinstance(data, dict)
            or not isinstance(connection, dict)
            or not isinstance(workspace := data.get("id"), str)
            or not workspace
            or connection.get("workspace") != workspace
            or not _is_studio_version(data.get("opencode_version"))
            or connection.get("version") != data.get("opencode_version")
            or not _session_id(ident)
        ):
            _refuse()
        url = connection.get("url")
        _endpoint(url)
        box.workspace_service.validate_endpoint(connection)
        password = connection["password"]
        token = base64.b64encode(("opencode:" + password).encode("ascii")).decode(
            "ascii"
        )
        hidden = (password, token)
        if any(secret in ident for secret in hidden):
            _refuse()
        directory = _directory(box.container_project(data))
        command = box.workspace_service.client_command(
            box,
            data,
            connection,
            [
                "python3",
                "-I",
                "-S",
                "-B",
                "-c",
                Path(__file__).read_text(encoding="utf-8"),
                *([_MANAGED_ARG] if managed else []),
                url,
                directory,
                ident,
                *(
                    ()
                    if data["opencode_version"] == NATIVE_VERSION
                    else (data["opencode_version"],)
                ),
            ],
        )
        value = _display_value(bridge(command, end), ident, hidden)
        _remaining(end)
        return value
    except ConversationError:
        raise
    except (
        box.BoxError,
        KeyError,
        OSError,
        TypeError,
        ValueError,
        OverflowError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        _refuse()


if __name__ == "__main__":
    try:
        _worker(*sys.argv[1:])
    except _WORKER_ERRORS:
        # No raw stdout/stderr failure or partial native body crosses the pipe.
        sys.exit(1)
