"""Unserved, one-use native Studio text Send over an existing owner lease."""

import base64
from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
import json
import math
import os
import re
import socket
import struct
from threading import Event, Lock
from time import monotonic

if __package__:
    from . import (
        web_named_owner,
        web_named_relay,
        web_native_pair,
        web_studio_compat,
        web_studio_conversation,
    )
else:
    import web_named_owner
    import web_named_relay
    import web_native_pair
    import web_studio_compat
    import web_studio_conversation

_NATIVE_VERSION = "2.4.1"
MAX_TEXT_BYTES = 4096
MAX_BODY_BYTES = 8192
_MAX_HEAD = 8192
_MAX_FIELDS = 64
_MAX_REPLY = 32 * 1024
_MAX_SECONDS = 6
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


class SendResult(Enum):
    REFUSED = "refused"  # No native POST attempted by this operation.
    QUEUED = "queued"  # Native acknowledgment, never evidence of execution.
    UNCONFIRMED = "unconfirmed"  # The input may already have reached OpenCode.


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


# The finite session log is a different HTTP contract from the prompt and
# /api/event. Never widen either of those readers to accept this response.
_TURN_BYTES = 192 * 1024
_TURN_EVENTS = 128
_TURN_PAGE_ROWS = 64
_TURN_PAGES = 3
_TURN_ROWS = _TURN_PAGE_ROWS * _TURN_PAGES
# The audited 2.4.1 build (698800f) reads after < seq <= its independently
# captured high-water mark. This upper-bound probe must return only that mark.
_LOG_PROBE = 2**53 - 1
_EVENT_ID = re.compile(r"evt_[0-9A-Za-z_-]{1,124}")


def _proof_body(raw, origin, status, mime, limit):
    seen, headers, body = web_native_pair._reply(raw, max_body=limit)
    if (
        seen != status
        or not raw.startswith(f"HTTP/1.1 {status} ".encode("ascii"))
        or not body
        or headers.keys()
        - {
            "content-length",
            "transfer-encoding",
            "content-type",
            "connection",
            "date",
            "vary",
            "cache-control",
            "x-accel-buffering",
            "x-content-type-options",
            "access-control-allow-origin",
            "access-control-allow-credentials",
        }
        or any(len(values) != 1 for values in headers.values())
        or headers.get("content-type") not in ([mime], [mime + "; charset=utf-8"])
        or headers.get("connection", ["close"]) != ["close"]
        or headers.get("access-control-allow-origin", [origin]) != [origin]
        or headers.get("access-control-allow-credentials", ["true"]) != ["true"]
    ):
        _refuse()
    if "transfer-encoding" not in headers:
        if headers.get("content-length") != [str(len(body))]:
            _refuse()
        return body
    if (
        mime != "text/event-stream"
        or headers["transfer-encoding"] != ["chunked"]
        or "content-length" in headers
    ):
        _refuse()
    decoded = bytearray()
    offset = 0
    while True:
        end = body.find(b"\r\n", offset, offset + 10)
        if end < 0 or re.fullmatch(rb"[0-9a-fA-F]{1,7}", body[offset:end]) is None:
            _refuse()
        size = int(body[offset:end], 16)
        offset = end + 2
        if body[offset + size : offset + size + 2] != b"\r\n":
            _refuse()
        if size == 0:
            if offset + 2 != len(body):
                _refuse()
            return bytes(decoded)
        decoded.extend(body[offset : offset + size])
        offset += size + 2


def _message_absent(raw, origin, root, ident):
    value = web_studio_conversation._json(
        _proof_body(raw, origin, 404, "application/json", 4096)
    )
    if (
        type(value) is not dict
        or value.keys() != {"_tag", "sessionID", "messageID", "message"}
        or value["_tag"] != "MessageNotFoundError"
        or value["sessionID"] != root
        or value["messageID"] != ident
        or type(value["message"]) is not str
    ):
        _refuse()


def _log_path(root, after):
    if not web_studio_conversation._session_id(root):
        _refuse()
    if after is not None and (type(after) is not int or not 0 <= after <= _LOG_PROBE):
        _refuse()
    cursor = "" if after is None else f"after={after}&"
    return f"/api/experimental/session/{root}/log?{cursor}follow=false"


def _turn_message_page(value):
    # Stock 2.4.1 omits both undefined cursors on the empty page.
    if value == {"data": [], "cursor": {}}:
        return {"data": [], "cursor": {"next": None, "previous": None}}
    return value


def _asc_turn_cursor(ident, direction):
    # 698800f encodes the endpoint row, order, and direction as unpadded
    # base64url JSON. Validate the server's cursor before following it.
    body = json.dumps(
        {"id": ident, "order": "asc", "direction": direction}, separators=(",", ":")
    ).encode("ascii")
    return base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")


def _durable_turn_rows(route, fetch):
    """Read one complete ordered prefix, inside the caller's root/log bracket."""
    remaining = _TURN_BYTES

    def read(path):
        nonlocal remaining
        if remaining <= 0:
            _refuse()
        raw = fetch(path, remaining)
        if type(raw) is not bytes or not 0 < len(raw) <= remaining:
            _refuse()
        remaining -= len(raw)
        return web_studio_conversation._json(raw)

    rows, seen = [], set()
    cursor = None
    for _ in range(_TURN_PAGES):
        # Preserve the old 65-row first request. The final limit includes
        # one sentinel above the remaining row cap, without an extra page.
        limit = min(_TURN_PAGE_ROWS + 1, _TURN_ROWS - len(rows) + 1)
        boundary = "order=asc" if cursor is None else f"cursor={cursor}"
        value = _turn_message_page(read(f"{route}?limit={limit}&{boundary}"))
        items, following = web_studio_conversation._page(value, limit)
        if len(rows) + len(items) > _TURN_ROWS:
            _refuse()
        for row in items:
            if (
                type(row) is not dict
                or not web_studio_conversation._message_id(ident := row.get("id"))
                or ident in seen
                or type(row.get("type")) is not str
                or row["type"] not in web_studio_conversation._MESSAGE_FIELDS
                or row["type"] == "location-switched"
            ):
                _refuse()
            seen.add(ident)
        if items:
            if value["cursor"]["previous"] != _asc_turn_cursor(
                items[0]["id"], "previous"
            ) or following != _asc_turn_cursor(items[-1]["id"], "next"):
                _refuse()
        elif cursor is not None:
            # A missing anchor also produces an empty page on this build.
            # Positively recheck it on the same root before accepting EOF.
            anchor = rows[-1]
            verified = web_studio_conversation._data(read(f"{route}/{anchor['id']}"))
            if _proof_digest(verified) != _proof_digest(anchor):
                _refuse()
        rows.extend(items)
        # Native returns a next cursor for every nonempty page, even a short
        # final one. Its SQL limit, not cursor presence, proves the end.
        if len(items) < limit:
            return rows
        cursor = following
    _refuse()


def _new_turn_rows(rows, prior_count, prior_digest):
    if len(rows) - prior_count < 3 or _proof_digest(rows[:prior_count]) != prior_digest:
        _refuse()
    return rows[prior_count:]


def _default_model_ref(value, model, *, id_key="id", require_variant=False):
    # Root info always spells the default; Model.Ref and browser prompt
    # metadata can omit it. No other variant or additional fields qualify.
    expected = {id_key: model["id"], "providerID": model["providerID"]}
    return type(value) is dict and (
        value == {**expected, "variant": "default"}
        or (not require_variant and value == expected)
    )


def _turn_log(raw, origin, root, after):
    body = _proof_body(raw, origin, 200, "text/event-stream", _TURN_BYTES)
    frames = body.split(b"\n\n", _TURN_EVENTS + 2)
    if not 2 <= len(frames) <= _TURN_EVENTS + 2:
        _refuse()
    if frames[-1] != b"":
        _refuse()
    events = []
    sequence = -1 if after is None else after
    for index, frame in enumerate(frames[:-1]):
        if not frame.startswith(b"data: ") or b"\n" in frame:
            _refuse()
        value = web_studio_conversation._json(frame[6:])
        if type(value) is not dict:
            _refuse()
        if value.get("type") == "log.synced":
            high = value.get("seq")
            if (
                index != len(frames) - 2
                or value.keys() != {"type", "aggregateID", "seq"}
                or value["aggregateID"] != root
                or type(high) is not int
                or not 0 <= high < _LOG_PROBE
                or (after == _LOG_PROBE and events)
                or (
                    after != _LOG_PROBE
                    and (high != sequence if events else high < max(0, sequence))
                )
            ):
                _refuse()
            return high, events
        durable, data = value.get("durable"), value.get("data")
        if (
            after == _LOG_PROBE
            or not {"id", "type", "created", "durable", "data"} <= value.keys()
            or value.keys()
            - {"id", "type", "created", "durable", "data", "location", "metadata"}
            or type(value["id"]) is not str
            or _EVENT_ID.fullmatch(value["id"]) is None
            or type(value["type"]) is not str
            or not web_studio_conversation._timestamp(value["created"])
            or type(durable) is not dict
            or durable.keys() != {"aggregateID", "seq", "version"}
            or durable["aggregateID"] != root
            or type(durable["seq"]) is not int
            or durable["seq"] != sequence + 1
            or type(durable["version"]) is not int
            or not 1 <= durable["version"] <= 2
            or type(data) is not dict
            or data.get("sessionID") != root
        ):
            _refuse()
        sequence += 1
        events.append(value)
    _refuse()


def _settled_turn(events, ident, text_digest, delivery, model):
    """Verify one admitted native execution, not a provider request count."""
    phase = 0
    assistants = set()
    text = set()
    final = idle = None
    for event in events:
        kind, data = event["type"], event["data"]
        if kind == "session.renamed":
            continue  # Stock title completion can cross execution settlement.
        if kind == "session.usage.recorded" and data.get("source") in (
            "title",
            "compaction",
        ):
            continue
        if kind == "session.inbox.enqueued" and phase == 0:
            item = data.get("item")
            if (
                data.get("inboxID") != ident
                or type(item) is not dict
                or item.get("type") != "user"
                or item.get("delivery") != delivery
                or type(payload := item.get("payload")) is not dict
                or type(value := payload.get("text")) is not str
                or _text_digest(value) != text_digest
                or any(
                    payload.get(key, []) != [] for key in ("files", "agents", "skills")
                )
            ):
                _refuse()
            phase = 1
        elif kind == "session.execution.started" and phase == 1:
            phase = 2
        elif kind == "session.instructions.updated" and phase in (2, 3):
            continue  # The runner can prepare the instruction baseline before delivery.
        elif kind == "session.inbox.delivered" and phase == 2:
            if data.get("inboxID") != ident:
                _refuse()
            phase = 3
        elif kind == "session.execution.succeeded" and phase == 3 and final in text:
            idle = "msg_" + event["id"][4:]
            phase = 4
        elif phase == 3:
            assistant = data.get("assistantMessageID")
            if kind in {
                "session.compaction.started",
                "session.compaction.ended",
                "session.compaction.failed",
            }:
                # They do not admit or deliver inbox work. A compaction attempt
                # cannot stand in for the final successful assistant.
                continue
            if not web_studio_conversation._message_id(assistant) or assistant == ident:
                _refuse()
            if kind == "session.step.started":
                if (
                    not _default_model_ref(data.get("model"), model)
                    or assistant in assistants
                ):
                    _refuse()
                assistants.add(assistant)
                final = None
            elif assistant not in assistants:
                _refuse()
            elif kind == "session.text.ended":
                value = data.get("text")
                if type(value) is not str:
                    _refuse()
                if value.strip():
                    text.add(assistant)
            elif kind == "session.step.ended":
                final = assistant if data.get("finish") == "stop" else None
            elif kind in {"session.step.failed", "session.retry.scheduled"}:
                final = None
            elif kind not in {
                "session.step.first-token",
                "session.step.streamed",
                "session.text.started",
                "session.reasoning.started",
                "session.reasoning.ended",
            }:
                _refuse()
        else:
            _refuse()
    return (final, idle) if phase == 4 else None


def _text_digest(text):
    return sha256(text.encode("utf-8")).digest()


def _proof_digest(value):
    return sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    ).digest()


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


class StudioSend:
    """Single explicit action on a borrowed, already verified private lease.

    Register ``cancel`` with the actual browser admission before ``execute``.
    ``observe`` must synchronously recheck the same owner generation and
    exact live authorized selection, not resolve a new owner or read a stale
    browser report. It must honor the passed absolute monotonic deadline.
    The caller holds admission and the same control stream through cleanup
    and any response. Construction is not an authentication mechanism.
    """

    def __init__(self, scope, *, control, observe, deadline):
        if (
            os.environ.get("OC_BOX_CONTAINER") == "1"
            or type(scope) is not SendScope
            or type(control) is not socket.socket
            or control.family != socket.AF_UNIX
            or control.type != socket.SOCK_STREAM
            or not callable(observe)
            or type(deadline) not in (int, float)
        ):
            _refuse()
        try:
            _remaining(deadline)
            control.getpeername()
            _, uid, _ = struct.unpack(
                "3i", control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )
            self._descriptor = web_named_owner._descriptor(control)
            if uid != os.getuid() or not web_named_owner._quiet_control(
                control, self._descriptor
            ):
                _refuse()
        except (OSError, ValueError, OverflowError, struct.error):
            _refuse()
        self._scope = scope
        self._control = control
        self._observe = observe
        self._deadline = min(deadline, monotonic() + _MAX_SECONDS)
        self._lock = Lock()
        self._cancelled = Event()
        self._used = self._post_attempted = self._retired = False
        self._upstream = self._child = None
        self._cleanup_confirmed = True

    @property
    def cleanup_confirmed(self):
        """Transport completion, independent of any native prompt outcome."""
        return self._cleanup_confirmed

    def cancel(self):
        """Latch cancellation and interrupt only this operation's transport."""
        with self._lock:
            self._cancelled.set()
            if self._upstream is not None:
                try:
                    self._upstream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # The registered stream might not be connected yet.

    def track(self, peer):
        """Internal registration hook for the fixed managed connector."""
        with self._lock:
            if peer is self._upstream:
                _refuse()
            if self._cancelled.is_set() or self._retired or self._upstream is not None:
                peer.close()
                _refuse()
            self._upstream = peer
        return peer

    def register_workspace(self, child):
        with self._lock:
            if (
                self._cancelled.is_set()
                or self._retired
                or self._child is not None
                or self._upstream is None
            ):
                _refuse()
            self._child = child
            self._cleanup_confirmed = False

    def _time_left(self):
        if self._cancelled.is_set() or not web_named_owner._quiet_control(
            self._control, self._descriptor
        ):
            _refuse()
        return _remaining(self._deadline)

    def _current(self):
        self._time_left()
        live = self._observe(self._deadline)
        if (
            type(live) is not SendScope
            or live != self._scope
            or live.browser is not self._scope.browser
        ):
            _refuse()
        self._time_left()

    def _start(self, box):
        # Reuse the managed transport and exact exec/cleanup boundary. The
        # container port is never a host dial target and stdin carries bytes.
        web_named_relay._ConnectorRegistration(
            self, self._scope.endpoint, self._current
        ).start_workspace_relay(
            box, container_id=self._scope.container_id, endpoint=self._scope.endpoint
        )

    def _request(self, auth, path, body=None):
        closing = body is not None
        fields = [
            f"{'POST' if closing else 'GET'} {path} HTTP/1.1",
            "Host: " + self._scope.endpoint.removeprefix("http://"),
            "Authorization: Basic " + auth,
            "Accept: application/json",
            "Accept-Encoding: identity",
            "Connection: " + ("close" if closing else "keep-alive"),
        ]
        if closing:
            fields += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
        wire = ("\r\n".join(fields) + "\r\n\r\n").encode("ascii") + (body or b"")
        peer = self._upstream
        if closing:
            self._current()
            with self._lock:
                peer.settimeout(self._time_left())
                self._post_attempted = True
        else:
            peer.settimeout(self._time_left())
        peer.sendall(wire)  # No retry, even if the kernel reports a short/failed write.

        def recv(size):
            peer.settimeout(self._time_left())
            return peer.recv(size)

        return _read_reply(recv, closing=closing)

    def _cleanup(self):
        try:
            with self._lock:
                self._retired = True  # Disallow a late or stale connector registration.
                if self._upstream is not None:
                    self._upstream.close()
                    self._upstream = None
        finally:
            if self._child is not None:
                self._child.close()
                self._cleanup_confirmed = self._child.confirmed

    def execute(self, box, *, native_password, text):
        """Attempt one explicit Send; return a fixed outcome and never retry."""
        with self._lock:
            if self._used:
                return SendResult.REFUSED
            self._used = True
        verified = False
        try:
            if (
                type(native_password) is not str
                or re.fullmatch(r"[A-Za-z0-9_-]{32,256}", native_password) is None
            ):
                _refuse()
            body = _native_body(text)
            auth = base64.b64encode(
                ("opencode:" + native_password).encode("ascii")
            ).decode("ascii")
            if native_password in text or auth in text:
                _refuse()
            self._current()
            self._start(box)
            self._current()
            route = _preflight(lambda path: self._request(auth, path), self._scope)
            _acknowledged(
                self._request(auth, route, body), self._scope.session_id, text
            )
            self._child.finish(self._deadline, self._current)
            self._current()
            verified = True
        except Exception:  # noqa: BLE001 - No raw prompt or private transport details.
            pass
        finally:
            try:
                self._cleanup()
            except Exception:  # noqa: BLE001 - Do not claim that cleanup was confirmed.
                self._cleanup_confirmed = False
        if verified and self.cleanup_confirmed:
            try:
                self._current()
            except Exception:  # noqa: BLE001 - Late cancellation still withholds acknowledgment.
                pass
            else:
                return SendResult.QUEUED
        return SendResult.UNCONFIRMED if self._post_attempted else SendResult.REFUSED
