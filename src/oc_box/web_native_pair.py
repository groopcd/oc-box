"""Strict parsers for the native OpenCode pairing and identity replies.

They open no listener and reach no service. No native cookie or pairing link
goes to the browser.
"""

import base64
import re
import time

if __package__:
    from .web_named_native_profile import (
        NamedNativeWireError,
        named_native_info,
        named_native_json,
    )
else:
    from web_named_native_profile import (
        NamedNativeWireError,
        named_native_info,
        named_native_json,
    )


_MAX_HEAD = 8192
_MAX_BODY = 8192
_CODE = re.compile(r"[A-Za-z0-9_-]{22}")
_VALUE = re.compile(r"[A-Za-z0-9_-]{10}\.[A-Za-z0-9_-]{43}")
_FIXED_COOKIE_ATTRIBUTES = frozenset(("path=/", "httponly", "samesite=lax"))
_COOKIE_MAX_AGE = re.compile(r"max-age=([1-9][0-9]{0,8})")


def _valid_cookie_attributes(attributes):
    lowered = {attribute.lower() for attribute in attributes}
    if (
        len(attributes) != 4
        or len(lowered) != 4
        or not _FIXED_COOKIE_ATTRIBUTES < lowered
    ):
        return False
    (extra,) = lowered - _FIXED_COOKIE_ATTRIBUTES
    match = _COOKIE_MAX_AGE.fullmatch(extra)
    return match is not None and 3600 <= int(match.group(1)) <= 34560000


class NativePairError(ValueError):
    """Fixed refusal without native output, endpoint, or credential details."""

    def __init__(self):
        super().__init__("Native workspace pairing could not be verified.")


def _refuse():
    raise NativePairError() from None


def _cookie_name(authority):
    # Both audited releases name this from the authority, not the TCP peer port.
    if type(authority) is not str:
        _refuse()
    _, sep, port = authority.partition(":")
    if not sep:
        return "opencode_session"
    if not port.isascii() or not port.isdigit():
        _refuse()
    port_number = int(port)
    if not 1 <= port_number <= 65535 or str(port_number) != port:
        _refuse()
    return f"opencode_session_{port_number & 0xFFFF}"


def _prefers_json_pair(version):
    if type(version) is not str:
        return False
    parts = version.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return False
    return tuple(int(p) for p in parts) >= (2, 6, 0)


def _basic_token_auth(token):
    if type(token) is not str or _VALUE.fullmatch(token) is None:
        _refuse()
    return "Basic " + base64.b64encode(("opencode:" + token).encode("ascii")).decode(
        "ascii"
    )


def _parse_token(reply):
    data = _json_reply(reply)
    if (
        data.keys() != {"token"}
        or type(value := data["token"]) is not str
        or _VALUE.fullmatch(value) is None
    ):
        _refuse()
    return value


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        _refuse()
    return remaining


def _reply(raw, *, max_body=_MAX_BODY):
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator or len(head) > _MAX_HEAD or len(body) > max_body:
        _refuse()
    status, *fields = head.split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [\x20-\x7e]*)?", status)
    if match is None:
        _refuse()
    headers = {}
    for field in fields:
        name, colon, value = field.partition(b":")
        if (
            not colon
            or re.fullmatch(rb"[A-Za-z0-9-]+", name) is None
            or re.fullmatch(rb"[\t\x20-\x7e]*", value) is None
        ):
            _refuse()
        headers.setdefault(name.lower().decode("ascii"), []).append(
            value.strip(b" \t").decode("ascii")
        )
    return int(match[1]), headers, body


def _json_reply(reply):
    status, headers, body = reply
    if (
        status != 200
        or not body
        or "set-cookie" in headers
        or "set-cookie2" in headers
        or "location" in headers
        or "transfer-encoding" in headers
        or headers.get("content-encoding", []) not in ([], ["identity"])
        or headers.get("content-type") != ["application/json"]
        or headers.get("content-length") != [str(len(body))]
    ):
        _refuse()
    try:
        result = named_native_json(body)
    except ValueError:
        _refuse()
    if type(result) is not dict:
        _refuse()
    return result


def _identity(reply, endpoint, version):
    info = _json_reply(reply)
    try:
        named_native_info(info, version, endpoint)
    except NamedNativeWireError:
        _refuse()
    return info


def _parse_cookie(reply, authority):
    status, headers, body = reply
    cookies = headers.get("set-cookie", [])
    # Audited native reply is an empty, chunked 302 (also accept explicit zero
    # length). There is nothing to forward or follow, even on success.
    if (
        status != 302
        or headers.get("location") != ["/"]
        or len(cookies) != 1
        or "set-cookie2" in headers
        or "content-encoding" in headers
        or (headers.get("transfer-encoding"), headers.get("content-length"), body)
        not in ((["chunked"], None, b"0\r\n\r\n"), (None, ["0"], b""))
    ):
        _refuse()
    pair, *attributes = [part.strip(" \t") for part in cookies[0].split(";")]
    name, equals, value = pair.partition("=")
    if (
        not equals
        or name != _cookie_name(authority)
        or _VALUE.fullmatch(value) is None
        or not _valid_cookie_attributes(attributes)
    ):
        _refuse()
    return value
