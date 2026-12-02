"""Closed request and private-pipe profile for two fixture-only provider roles."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re

import studio_fixture_provider as legacy


_PROTOCOL = "studio-guest-role-provider-v1"
MAX_FRAME = 512  # One atomic write on a private POSIX pipe.
_SHA = re.compile(r"[0-9a-f]{64}")
_ROOT = legacy.GUEST_SESSION
_CHAT = (("user", legacy.SEND_TEXT), ("assistant", legacy.REPLY_TEXT))
_ORIGINAL = (
    ("user", "Synthetic Studio Original OpenCode Send."),
    ("assistant", "Synthetic Original OpenCode Send received."),
)
_REPEAT = (
    ("user", "Synthetic Studio Brave retained-history Send."),
    ("assistant", "Synthetic Brave retained-history Send received."),
)


class RoleWireRefused(ValueError):
    """Fixed refusal; never include wire data."""


def require(ok):
    if not ok:
        raise RoleWireRefused("Studio fixture role-provider evidence was not verified.")


@dataclass(frozen=True, repr=False, slots=True)
class RoleProfile:
    role: str
    root: str
    transcript: tuple[tuple[str, str], ...]
    reply: str


_SEED = (("user", "SYNTHETIC_" + _ROOT),)
_PROFILES = {
    "primary_original_open_code": RoleProfile(
        "primary_original_open_code",
        _ROOT,
        _SEED + _CHAT + _ORIGINAL[:1],
        _ORIGINAL[1][1],
    ),
    "repeat": RoleProfile(
        "repeat", _ROOT, _SEED + _CHAT + _ORIGINAL + _REPEAT[:1], _REPEAT[1][1]
    ),
}


def profile(role):
    require(type(role) is str and role in _PROFILES)
    return _PROFILES[role]


def _encoded(value):
    return json.dumps(
        value, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def projection_digest(role, root, transcript):
    data = _encoded([role, root, legacy.MODEL, True, transcript])
    return sha256(b"oc-box/fixture-provider-request/v1\0" + data).hexdigest()


def check_request(value, *, role, root, expected):
    """Project exact observed messages after the pinned HTTP/body checks."""
    try:
        require(
            type(value) is dict
            and value.get("model") == legacy.MODEL
            and value.get("stream") is True
            and type(tools := value.get("tools", [])) is list
            and len(tools) <= 64
            and all(
                type(item) is dict and item.get("type") == "function" for item in tools
            )
            and value.get("tool_choice") in (None, "none", "auto")
            and type(messages := value.get("messages")) is list
            and 1 <= len(messages) <= 16
        )
        observed = []
        size = 0
        for msg in messages:
            require(type(msg) is dict)
            role_name = msg.get("role")
            text = legacy._message_text(msg)
            size += len(text.encode("utf-8"))
            require(size <= legacy._BODY_LIMIT)
            if role_name != "system" or observed:
                observed.append((role_name, text))
        require(tuple(observed) == expected)
        # Hash the actual parsed projection, never the expected transcript.
        return projection_digest(role, root, observed)
    except (ValueError, TypeError, RecursionError):
        raise RoleWireRefused(
            "Studio fixture provider request was not verified."
        ) from None


def _frame(event, scope, **fields):
    require(scope is profile(scope.role))
    data = (
        _encoded(
            {
                "protocol": _PROTOCOL,
                "event": event,
                "role": scope.role,
                "root": scope.root,
                **fields,
            }
        )
        + b"\n"
    )
    require(len(data) <= MAX_FRAME)
    return data


def ready_frame(scope):
    return _frame("ready", scope, port=legacy.GUEST_PORT)


def result_frame(scope, request_sha256, reply_sha256):
    require(
        type(request_sha256) is str
        and _SHA.fullmatch(request_sha256)
        and type(reply_sha256) is str
        and _SHA.fullmatch(reply_sha256)
    )
    return _frame(
        "result",
        scope,
        requests=1,
        completed=1,
        request_sha256=request_sha256,
        reply_sha256=reply_sha256,
    )


def checked_result(raw, scope):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_FRAME)
    try:
        value = json.loads(raw.decode("ascii"))
        require(type(value) is dict)
        request, reply = value.get("request_sha256"), value.get("reply_sha256")
        # The exact re-encoding checks the closed fields as well as duplicate
        # keys, integer counts, ordering, framing and the selected role/root.
        require(raw == result_frame(scope, request, reply))
        return request, reply
    except (ValueError, RecursionError):
        raise RoleWireRefused(
            "Studio fixture role-provider result was not verified."
        ) from None
