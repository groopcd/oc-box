"""Internal native pairing for the dedicated local HTTPS workspace origin.

The caller must have independently authorized the sign-in and hold the verified
workspace_service.attach lease throughout issuance and use. This is not browser
admission, workspace discovery, a revocation mechanism, or a request handler.
It opens no listener. No native cookie or pairing link goes to the browser.
"""

import base64
import os
import re
import select
import socket
import subprocess
import sys
import time
from pathlib import Path

if __package__:
    from .web_admission import WebBinding
    from .web_local_origins import WORKSPACE_HOST
    from .web_named_native_profile import (
        NamedNativeWireError,
        named_native_info,
        named_native_json,
        named_native_port,
        named_native_supports,
        named_native_worker_source,
    )
    from .web_tls import HTTPSOrigin
elif __name__ != "__main__":
    from web_admission import WebBinding
    from web_local_origins import WORKSPACE_HOST
    from web_named_native_profile import (
        NamedNativeWireError,
        named_native_info,
        named_native_json,
        named_native_port,
        named_native_supports,
        named_native_worker_source,
    )
    from web_tls import HTTPSOrigin


_HOST_TIMEOUT = 8
_WORKER_TIMEOUT = 5
_MAX_HEAD = 8192
_MAX_BODY = 8192
_CODE = re.compile(r"[A-Za-z0-9_-]{22}")
_VALUE = re.compile(r"[A-Za-z0-9_-]{10}\.[A-Za-z0-9_-]{43}")
_VALUE_SIZE = 54
_BASIC_PREFIX = "basic:"
_BRIDGE_MAX = _VALUE_SIZE + len(_BASIC_PREFIX)
_ATTRIBUTES = {"max-age=2592000", "path=/", "httponly", "samesite=lax"}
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


def _authority(origin):
    if (
        type(origin) is not HTTPSOrigin
        or origin.hostname != WORKSPACE_HOST
        or type(origin.port) is not int
        or (origin.port != 443 and not 1024 <= origin.port <= 65535)
    ):
        _refuse()
    return origin.value.removeprefix("https://")


def _port(endpoint):
    try:
        return named_native_port(endpoint)
    except NamedNativeWireError:
        _refuse()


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


class NativeCookie:
    """Private upstream credential, not a browser cookie or an admission grant."""

    __slots__ = ("_auth_mode", "_binding", "_owner_current", "_scope", "_value")

    def __init__(
        self,
        binding,
        endpoint,
        authority,
        value,
        *,
        version,
        owner_current,
        auth_mode="cookie",
    ):
        if (
            type(binding) is not WebBinding
            or binding.origin != "https://" + authority
            or not named_native_supports(version)
            or not callable(owner_current)
            or type(value) is not str
            or _VALUE.fullmatch(value) is None
            or auth_mode not in ("cookie", "basic")
        ):
            _refuse()
        self._binding = binding
        self._scope = endpoint, authority, version
        self._value = value
        self._owner_current = owner_current
        self._auth_mode = auth_mode

    def upstream_cookie(self, *, binding, endpoint, origin, version):
        """Return only the Cookie value for this trusted, still-leased upstream.

        Do not send it in a browser response, merge it with browser cookies,
        rebind it, log it or persist it. It has native workspace-wide authority.
        """
        authority = _authority(origin)
        if (
            type(binding) is not WebBinding
            or binding != self._binding
            or self._scope != (endpoint, authority, version)
            or not _owner_matches(self._owner_current, binding)
        ):
            _refuse()
        return _cookie_name(authority) + "=" + self._value

    def upstream_auth_header(self, *, binding, endpoint, origin, version):
        """Return the exact native upstream auth (name, value) header pair.

        Uses ``Cookie`` on OpenCode 2.3-2.5 cookie-mode daemons and
        ``Authorization: Basic ...`` on OpenCode 2.6+ zero-cookie token daemons.
        """
        cookie = self.upstream_cookie(
            binding=binding, endpoint=endpoint, origin=origin, version=version
        )
        if self._auth_mode == "basic":
            return ("Authorization", _basic_token_auth(self._value))
        return ("Cookie", cookie)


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


def _exchange(
    port,
    authority,
    deadline,
    route,
    *,
    method="GET",
    auth=None,
    cookie=None,
    accept=None,
):
    # Standalone worker inside the providerless Podman exec bridge. Neither
    # Host nor Origin changes the literal loopback TCP destination. No client
    # headers, proxy discovery, HTTP library logging, redirects or retries.
    if accept is None:
        accept = "text/html" if route.startswith("/auth/") else "application/json"
    fields = [
        f"{method} {route} HTTP/1.1",
        f"Host: {authority}",
        f"Origin: https://{authority}",
        "Accept: " + accept,
        "Accept-Encoding: identity",
        "Connection: close",
    ]
    if method == "POST":
        fields.append("Content-Length: 0")
    if auth is not None:
        fields.append("Authorization: " + auth)
    if cookie is not None:
        fields.append("Cookie: " + cookie)
    limit = _MAX_HEAD + 4 + _MAX_BODY
    raw = bytearray()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as peer:
        peer.settimeout(_remaining(deadline))
        peer.connect(("127.0.0.1", port))
        peer.settimeout(_remaining(deadline))
        peer.sendall(("\r\n".join(fields) + "\r\n\r\n").encode("ascii"))
        while True:
            peer.settimeout(_remaining(deadline))
            chunk = peer.recv(min(4096, limit + 1 - len(raw)))
            if not chunk:
                return _reply(raw)
            raw.extend(chunk)
            if len(raw) > limit:
                _refuse()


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


def _worker(endpoint, authority, version):
    port = _port(endpoint)
    if (
        not named_native_supports(version)
        or re.fullmatch(r"[a-z0-9.-]{1,253}(?::[1-9][0-9]{0,4})?", authority) is None
    ):
        _refuse()
    password = os.environ.pop("OPENCODE_PASSWORD", "")
    if re.fullmatch(r"[A-Za-z0-9_-]{32,256}", password) is None:
        _refuse()
    auth = "Basic " + base64.b64encode(("opencode:" + password).encode("ascii")).decode(
        "ascii"
    )
    deadline = time.monotonic() + _WORKER_TIMEOUT

    def fetch(route, **options):
        return _exchange(port, authority, deadline, route, **options)

    status, headers, _ = fetch("/api/info")
    if status != 401 or {"set-cookie", "set-cookie2", "location"} & headers.keys():
        _refuse()
    before = _identity(fetch("/api/info", auth=auth), endpoint, version)
    minted = _json_reply(fetch("/api/pair", method="POST", auth=auth))
    if (
        minted.keys() != {"code", "expires_in"}
        or type(code := minted["code"]) is not str
        or _CODE.fullmatch(code) is None
        or type(minted["expires_in"]) is not int
        or minted["expires_in"] != 300
    ):
        _refuse()
    redeemed = fetch(
        "/auth/connect/" + code,
        accept="application/json" if _prefers_json_pair(version) else "text/html",
    )
    if redeemed[0] == 302:
        value = _parse_cookie(redeemed, authority)
        auth_mode = "cookie"
    else:
        value = _parse_token(redeemed)
        auth_mode = "basic"
    if any(secret in value for secret in (code, password, auth[6:])):
        _refuse()
    paired = _identity(
        fetch(
            "/api/info",
            **(
                {"auth": _basic_token_auth(value)}
                if auth_mode == "basic"
                else {"cookie": _cookie_name(authority) + "=" + value}
            ),
        ),
        endpoint,
        version,
    )
    if paired != before:
        _refuse()
    wire_out = (_BASIC_PREFIX + value) if auth_mode == "basic" else value
    sys.stdout.buffer.write(wire_out.encode("ascii"))


def _read_bridge(command):
    # Do not use an unbounded capture or include stdout/stderr in diagnostics.
    deadline = time.monotonic() + _HOST_TIMEOUT
    process = subprocess.Popen(
        command,
        env=command.environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        output = bytearray()
        with process.stdout as stream:
            while True:
                if not select.select([stream], [], [], _remaining(deadline))[0]:
                    _refuse()
                chunk = os.read(stream.fileno(), _BRIDGE_MAX + 1 - len(output))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > _BRIDGE_MAX:
                    _refuse()
        if process.wait(timeout=_remaining(deadline)) != 0:
            _refuse()
        text = output.decode("ascii")
        if len(text) == _VALUE_SIZE and _VALUE.fullmatch(text) is not None:
            return "cookie", text
        if (
            len(text) == _BRIDGE_MAX
            and text.startswith(_BASIC_PREFIX)
            and _VALUE.fullmatch(text[len(_BASIC_PREFIX) :]) is not None
        ):
            return "basic", text[len(_BASIC_PREFIX) :]
        _refuse()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=1)


def _owner_matches(owner_current, binding):
    try:
        return owner_current(binding) is True
    except Exception:  # noqa: BLE001 - lease check errors fail closed with no raw diagnostics.
        return False


def pair_cookie(box, data, connection, *, origin, binding, owner_current):
    """Mint once on an already-held, verified exact-release private workspace lease.

    Supply the origin from the trusted local TLS profile, never Host/Origin
    request headers. The only subprocess output accepted is the verified
    native token, carried over a private bounded pipe. A refusal is not proof
    that native minting had no side effects. This helper does not retry.
    """
    try:
        authority = _authority(origin)
        if (
            type(data) is not dict
            or type(connection) is not dict
            or type(workspace := data.get("id")) is not str
            or not workspace
            or connection.get("workspace") != workspace
            or not named_native_supports(version := data.get("opencode_version"))
            or connection.get("version") != version
            or type(binding) is not WebBinding
            or binding.workspace_id != workspace
            or binding.origin != origin.value
            or not _owner_matches(owner_current, binding)
        ):
            _refuse()
        endpoint = connection.get("url")
        _port(endpoint)
        box.workspace_service.validate_endpoint(connection)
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
                named_native_worker_source(Path(__file__).read_text(encoding="utf-8")),
                endpoint,
                authority,
                version,
            ],
        )
        auth_mode, value = _read_bridge(command)
        if not _owner_matches(owner_current, binding):
            _refuse()
        return NativeCookie(
            binding,
            endpoint,
            authority,
            value,
            version=version,
            owner_current=owner_current,
            auth_mode=auth_mode,
        )
    except (
        box.BoxError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ):
        pass
    _refuse()


if __name__ == "__main__":
    try:
        _worker(*sys.argv[1:])
    except Exception:  # noqa: BLE001 - worker refusal must not print native data or tracebacks.
        sys.exit(1)
