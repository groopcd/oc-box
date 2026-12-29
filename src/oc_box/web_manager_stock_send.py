"""The pinned stock 2.4.1 plain-text composer wire, not a generic prompt API."""

from dataclasses import dataclass
import json
import re

if __package__:
    from . import web_native_pair as native
else:
    import web_native_pair as native


MAX_BODY = 8192
MAX_REPLY = 16384
MAX_IDS = 16  # No eviction within the original launch, even on failure.
_MESSAGE_ID = re.compile(r"msg_[0-9a-f]{12}[0-9A-Za-z]{14}")
_CHOICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_SIZE = re.compile(rb"[1-9][0-9]{0,3}")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class Prompt:
    raw: bytes
    ident: str
    text: str
    delivery: str
    agent: str
    model: dict

    def metadata(self):
        return {
            "displayText": self.text,
            "comments": [],
            "attachments": [],
            "agent": self.agent,
            "model": self.model,
        }


def target(selected):
    return selected.detail + b"/prompt"


def request(site, selected, cookie, prompt, *, auth_header=None):
    auth_line = (
        f"{auth_header[0]}: {auth_header[1]}"
        if auth_header is not None
        else f"Cookie: {cookie}"
    )
    head = (
        f"POST {target(selected).decode('ascii')} HTTP/1.1\r\n"
        f"Host: {site.authority}\r\nOrigin: {site.origin}\r\n{auth_line}\r\n"
        "Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(prompt.raw)}\r\n\r\n"
    )
    return head.encode("ascii") + prompt.raw


def content_length(fields, origin, expected):
    length = fields.get(b"content-length", b"")
    if (
        origin != expected
        or fields.get(b"content-type") != b"application/json"
        or _SIZE.fullmatch(length) is None
        or int(length) > MAX_BODY
        or fields.keys() & {b"range", b"if-range"}
        or any(name.startswith(b"x-opencode-") for name in fields)
    ):
        native._refuse()
    return int(length)


def parse(raw):
    try:
        value = native.named_native_json(raw)
        if (
            type(value) is not dict
            or value.keys()
            != {"id", "text", "files", "agents", "skills", "metadata", "delivery"}
            or type(ident := value["id"]) is not str
            or _MESSAGE_ID.fullmatch(ident) is None
            or type(text := value["text"]) is not str
            or not text.strip()
            or len(text.encode("utf-8")) > 4096
            or any(
                (ord(ch) < 32 or 127 <= ord(ch) < 160) and ch not in "\t\n"
                for ch in text
            )
            or any(value[key] != [] for key in ("files", "agents", "skills"))
            or (delivery := value["delivery"]) not in ("steer", "queue")
            or type(meta := value["metadata"]) is not dict
            or not _choice(agent := meta.get("agent"))
            or type(model := meta.get("model")) is not dict
            or not {"modelID", "providerID"} <= model.keys()
            or model.keys() - {"modelID", "providerID", "variant"}
            or not all(_choice(part) for part in model.values())
        ):
            native._refuse()
        prompt = Prompt(raw, ident, text, delivery, agent, model)
        if meta != prompt.metadata():
            native._refuse()
        return prompt
    except (ValueError, RecursionError):
        native._refuse()


def _choice(value):
    return type(value) is str and _CHOICE.fullmatch(value) is not None


def check_target(detail, prompt):
    # The caller also confirms the exact root, project, directory and archive
    # state. Stock steer only sends without another mutation when its agent and
    # model already match; this lane never switches either or commits a revert.
    if "revert" in detail:
        native._refuse()
    if prompt.delivery == "steer":
        model = {**prompt.model, "id": prompt.model["modelID"]}
        del model["modelID"]
        if detail.get("agent") != prompt.agent or detail.get("model") != model:
            native._refuse()


def check_ack(raw, session, prompt):
    _, _, body = native._reply(raw, max_body=MAX_REPLY)
    value = native.named_native_json(body)
    if (
        type(value) is not dict
        or value.keys() != {"data"}
        or type(row := value["data"]) is not dict
        or row.keys() != {"id", "sessionID", "time", "type", "payload", "delivery"}
        or row["id"] != prompt.ident
        or row["sessionID"] != session
        or row["type"] != "user"
        or row["delivery"] != prompt.delivery
        or type(times := row["time"]) is not dict
        or times.keys() != {"created"}
        or type(times["created"]) not in (int, float)
        or not 0 <= times["created"] <= 2**53 - 1
        or type(payload := row["payload"]) is not dict
        or payload.get("text") != prompt.text
        or payload.get("metadata") != prompt.metadata()
        or payload.keys() - {"text", "metadata", "files", "agents", "skills"}
        or any(payload.get(key, []) != [] for key in ("files", "agents", "skills"))
    ):
        native._refuse()


def _conflict(message):
    # The stock SDK decodes 409, unlike a generic 5xx body. The fixed
    # message identifies the relay, not a claimed native result.
    body = json.dumps({"_tag": "ConflictError", "message": message}).encode("ascii")
    return (
        b"HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\n"
        b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
        + body
    )


REFUSED = _conflict("oc-box did not forward this Send.")
CREDENTIAL = _conflict(
    "oc-box did not forward this Send: it contains this workspace's OpenCode "
    "password, token or sign-in cookie."
)
USED = _conflict(
    "oc-box already handled this message ID. Check the native session before sending again."
)
UNCONFIRMED = _conflict(
    "oc-box could not confirm Send. It may have reached OpenCode. Check the native session; do not resend."
)


class Gate:
    """Original launch only. All transitions are under its possession lock."""

    def __init__(self):
        self.active = None
        self.dispatched = None
        self.seen = set()
        self.unconfirmed = False

    def claim(self, ident):
        if self.unconfirmed:
            return UNCONFIRMED
        if ident in self.seen:
            return USED
        if len(self.seen) >= MAX_IDS:
            return REFUSED
        self.seen.add(ident)
        return None
