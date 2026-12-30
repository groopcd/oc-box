"""Scope, preflight and reply checks for one native Studio text Send."""

from dataclasses import dataclass, field
import json
import math
import re
from time import monotonic

if __package__:
    from . import (
        web_native_pair,
        web_studio_compat,
        web_studio_conversation,
    )
else:
    import web_native_pair
    import web_studio_compat
    import web_studio_conversation

MAX_TEXT_BYTES = 4096
MAX_BODY_BYTES = 8192
_MAX_HEAD = 8192
_MAX_FIELDS = 64
_MAX_REPLY = 32 * 1024
_FORBIDDEN_HEADERS = {
    "transfer-encoding",
    "trailer",
    "upgrade",
    "location",
    "refresh",
    "set-cookie",
    "set-cookie2",
    "www-authenticate",
    "proxy-authenticate",
    "authentication-info",
    "proxy-authentication-info",
}


class SendError(ValueError):
    """Fixed refusal; no request, target, private credential or native diagnostic."""

    def __init__(self):
        super().__init__("The Studio Send operation could not be verified.")


def _refuse():
    raise SendError() from None


@dataclass(frozen=True, slots=True, repr=False)
class SendScope:
    """Trusted shell snapshot, never construct from request fields.

    The producer attests the exact authenticated browser handle, owner run and
    selected session. The opaque browser is compared by identity, not claims.
    """

    workspace_id: str
    owner_generation: str
    container_id: str
    endpoint: str
    project: str
    version: str
    session_id: str
    selection_generation: int
    browser: object = field(compare=False)

    def __post_init__(self):
        if (
            any(
                type(value) is not str
                or len(value) != width
                or re.fullmatch(r"[a-f0-9]+", value) is None
                for value, width in (
                    (self.workspace_id, 32),
                    (self.owner_generation, 32),
                    (self.container_id, 64),
                )
            )
            or type(self.version) is not str
            or not web_studio_conversation._is_studio_version(self.version)
            or not web_studio_conversation._session_id(self.session_id)
            or type(self.selection_generation) is not int
            or not 0 <= self.selection_generation <= 2**53 - 1
            or self.browser is None
            or isinstance(self.browser, (str, bytes, int, float))
        ):
            _refuse()
        try:
            if web_studio_conversation._endpoint(self.endpoint)[0] != self.endpoint:
                _refuse()
            web_studio_conversation._directory(self.project)
        except ValueError:
            _refuse()


def _remaining(deadline):
    left = deadline - monotonic()
    if not math.isfinite(left) or left <= 0:
        _refuse()
    return left


def _native_body(text):
    if (
        type(text) is not str
        or not 0 < len(text) <= MAX_TEXT_BYTES
        or not text.strip()
        or any(
            (ord(char) < 32 or 127 <= ord(char) < 160) and char not in "\t\n"
            for char in text
        )
        or len(text.encode("utf-8")) > MAX_TEXT_BYTES
    ):
        _refuse()
    # Native assigns its own correctly ordered message ID. No browser ID,
    # metadata, attachments, model, agent or permission fields enter this body.
    value = {"text": text, "delivery": "queue", "resume": True}
    body = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_BODY_BYTES:
        _refuse()
    return body


def _acknowledged(value, session, text):
    data = web_studio_conversation._data(value)
    if (
        type(data) is not dict
        or set(data) != {"id", "sessionID", "time", "type", "payload", "delivery"}
        or not web_studio_conversation._message_id(data["id"])
        or data["sessionID"] != session
        or data["type"] != "user"
        or data["delivery"] != "queue"
        or data["payload"] != {"text": text}
        or type(times := data["time"]) is not dict
        or set(times) != {"created"}
        or not web_studio_conversation._timestamp(times["created"])
    ):
        _refuse()
    return data["id"]


def _turn_message_page(value):
    # Stock 2.4.1 omits both undefined cursors on the empty page.
    if value == {"data": [], "cursor": {}}:
        return {"data": [], "cursor": {"next": None, "previous": None}}
    return value


def _read_reply(recv, *, closing, limit=_MAX_REPLY, raw=False, form_origin=None):
    """Strict single response for the outstanding fixed request; no pipelining."""
    if (
        type(limit) is not int
        or not 1 <= limit <= web_studio_conversation.LIVE_MAX_REPLY_BYTES
    ):
        _refuse()
    data = bytearray()
    separator = b"\r\n\r\n"
    while (boundary := data.find(separator)) < 0:
        room = _MAX_HEAD - len(data)
        if room <= 0 or not (chunk := recv(min(4096, room))):
            _refuse()
        data.extend(chunk)
    split = boundary + len(separator)
    head = bytes(data[:split])
    status, headers, _ = web_native_pair._reply(head)
    lengths = headers.get("content-length", ())
    if form_origin is not None and status == 204:
        if (
            not head.startswith(b"HTTP/1.1 204 ")
            or not closing
            or headers.keys()
            - {
                "connection",
                "date",
                "vary",
                "access-control-allow-origin",
                web_studio_compat.CACHE_EXPOSE_HEADER,
            }
            or any(len(values) != 1 for values in headers.values())
            or headers.get("connection") != ["close"]
            or headers.get("vary", ["Origin"]) != ["Origin"]
            or headers.get("access-control-allow-origin", [form_origin])
            != [form_origin]
            or not web_studio_compat.valid_cache_exposure(headers)
            or len(data) != split
            or recv(1)
        ):
            _refuse()
        return True
    allowed = (400, 404, 409) if form_origin is not None else (200,)
    if (
        not head.startswith(b"HTTP/1.1 ")
        or head[:boundary].count(b"\r\n") > _MAX_FIELDS
        or status not in allowed
        or headers.keys() & _FORBIDDEN_HEADERS
        or (
            headers.get("connection") != ["close"]
            if closing
            else headers.get("connection") not in (None, ["keep-alive"])
        )
        or headers.get("content-encoding", []) not in ([], ["identity"])
        or [v.lower() for v in headers.get("content-type", [])]
        not in (["application/json"], ["application/json; charset=utf-8"])
        or len(lengths) != 1
        or re.fullmatch(r"[1-9][0-9]{0," + str(len(str(limit)) - 1) + r"}", lengths[0])
        is None
        or (length := int(lengths[0])) > limit
    ):
        _refuse()
    body = data[split:]
    if len(body) > length:
        _refuse()
    while len(body) < length:
        chunk = recv(min(4096, length - len(body)))
        if not chunk:
            _refuse()
        body.extend(chunk)
    if closing and recv(1):
        _refuse()
    payload = bytes(body)
    if form_origin is not None:
        return False  # Native definitive refusal; discard the private error body.
    return payload if raw else web_studio_conversation._json(payload)


def _undo_pending(get, session_id):
    """Whether the session holds a staged revert, refusing if it cannot be told."""
    session = web_studio_conversation._data(get("/api/session/" + session_id))
    if type(session) is not dict or session.get("id") != session_id:
        _refuse()
    return session.get("revert") is not None


def _preflight(get, scope, *, live_attached=False):
    route = "/api/session/" + scope.session_id

    def target():
        evidence = web_studio_conversation._snapshot(
            get,
            scope.endpoint,
            scope.project,
            route,
            scope.session_id,
            expected_version=scope.version,
            live_attached=live_attached,
        )
        session = evidence[-1]
        if (not live_attached and "parentID" in session) or "archived" in session[
            "time"
        ]:
            _refuse()
        return evidence

    before = target()
    if live_attached:
        return route + "/prompt"
    web_studio_conversation._require_unmoved(get, route + "/message")
    active = web_studio_conversation._data(get("/api/session/active"))
    if (
        type(active) is not dict
        or scope.session_id in active
        or any(
            not web_studio_conversation._session_id(ident)
            or state != {"type": "running"}
            for ident, state in active.items()
        )
        or web_studio_conversation._data(get(route + "/inbox")) != []
        or target() != before
    ):
        _refuse()
    return route + "/prompt"
