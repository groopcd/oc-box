"""Unserved host transport for the reviewed Studio text provider."""

import json
import math
import os
import re
import socket
import ssl
from time import monotonic
from typing import Callable


_HOST = "api.openai.com"
_PATH = "/v1/chat/completions"
_MODEL = "gpt-4.1-mini"
_REPLY_MODELS = {_MODEL, "gpt-4.1-mini-2025-04-14"}
_MAX_TOKENS = 2000
MAX_REQUEST_BYTES = 128 * 1024
MAX_SECONDS = 90
_IO_TIMEOUT = 10
_HEAD_LIMIT = 16 * 1024
_BODY_LIMIT = 1024 * 1024
_WIRE_LIMIT = 2 * _BODY_LIMIT
_EVENT_LIMIT = 16 * 1024
_TEXT_LIMIT = 64 * 1024
_READ_SIZE = 4096
_DONE_FRAME = b"data: [DONE]\n\n"
_BEARER = re.compile(r"[A-Za-z0-9._~+/-]+=*")
_FIELD = re.compile(rb"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
_ID = re.compile(r"chatcmpl-[A-Za-z0-9_-]{1,128}")
_USAGE_FIELDS = {"prompt_tokens", "completion_tokens", "total_tokens"}


class ProviderRequestRefused(ValueError):
    """This invocation did not begin writing a POST."""

    def __init__(self):
        super().__init__("The reviewed Studio provider request was refused.")


class ProviderExchangeUnconfirmed(ValueError):
    """The POST may have reached the provider; never replay it."""

    def __init__(self):
        super().__init__("The reviewed Studio provider exchange was not confirmed.")


class _Invalid(ValueError):
    pass


def _require(ok):
    if not ok:
        raise _Invalid()


def _json(raw):
    def unique(pairs):
        value = dict(pairs)
        _require(len(value) == len(pairs))
        return value

    def integer(number):
        _require(len(number) <= 20)
        return int(number)

    def finite(number):
        value = float(number)
        _require(math.isfinite(value))
        return value

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique,
        parse_int=integer,
        parse_float=finite,
        parse_constant=finite,
    )


def _encode(value):
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    ).encode("utf-8")


def _message(value):
    _require(
        type(value) is dict
        and value.keys() == {"role", "content"}
        and value["role"] in ("system", "user", "assistant")
    )
    content = value["content"]
    if type(content) is list:
        _require(
            1 <= len(content) <= 64
            and all(
                type(part) is dict
                and part.keys() == {"type", "text"}
                and part["type"] == "text"
                and type(part["text"]) is str
                for part in content
            )
        )
        content = "".join(part["text"] for part in content)
    _require(type(content) is str)
    return {"role": value["role"], "content": content}


def _request(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_REQUEST_BYTES)
    value = _json(raw)
    _require(
        type(value) is dict
        and value.keys()
        <= {
            "model",
            "messages",
            "stream",
            "store",
            "stream_options",
            "max_tokens",
            "max_completion_tokens",
            "temperature",
            "top_p",
            "tools",
            "tool_choice",
        }
        and value.get("model") == _MODEL
        and value.get("stream") is True
        and value.get("store", False) is False
    )
    messages = value.get("messages")
    _require(type(messages) is list and 1 <= len(messages) <= 64)
    messages = [_message(message) for message in messages]
    _require(messages[-1]["role"] == "user" and messages[-1]["content"])

    # Stock may advertise function declarations even with tools denied.
    # Treat them as inert input; send neither schemas nor tool options.
    tools = value.get("tools", [])
    _require(
        type(tools) is list
        and len(tools) <= 64
        and all(
            type(tool) is dict
            and tool.keys() == {"type", "function"}
            and tool["type"] == "function"
            and type(tool["function"]) is dict
            for tool in tools
        )
        and value.get("tool_choice") in (None, "none", "auto")
    )
    _require(not {"max_tokens", "max_completion_tokens"} <= value.keys())
    tokens = value.get("max_completion_tokens", value.get("max_tokens", _MAX_TOKENS))
    _require(type(tokens) is int and 1 <= tokens <= _MAX_TOKENS)
    request = {
        "model": _MODEL,
        "stream": True,
        "store": False,
        "messages": messages,
        "max_completion_tokens": tokens,
    }
    if "stream_options" in value:
        options = value["stream_options"]
        _require(
            type(options) is dict
            and options.keys() == {"include_usage"}
            and type(options["include_usage"]) is bool
        )
        request["stream_options"] = options
    for name, maximum in (("temperature", 2), ("top_p", 1)):
        if name in value:
            number = value[name]
            _require(type(number) in (int, float) and 0 <= number <= maximum)
            request[name] = number
    payload = _encode(request)
    _require(len(payload) <= MAX_REQUEST_BYTES)
    return payload


def _remaining(deadline):
    remaining = deadline - monotonic()
    _require(remaining > 0)
    return remaining


def _timeout(peer, deadline):
    peer.settimeout(min(_IO_TIMEOUT, _remaining(deadline)))


def _connect(deadline):
    # Use the platform CA locations, not SSL_CERT_FILE/DIR overrides or
    # create_default_context()'s ambient SSLKEYLOGFILE support.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    paths = ssl.get_default_verify_paths()
    cafile = paths.openssl_cafile if os.path.isfile(paths.openssl_cafile) else None
    capath = paths.openssl_capath if os.path.isdir(paths.openssl_capath) else None
    _require(cafile or capath)
    context.load_verify_locations(cafile=cafile, capath=capath)
    _remaining(deadline)
    # The system resolver is synchronous; recheck its deadline on return
    # before opening the sole connection. The resolver never sees the key.
    family, kind, proto, _, address = socket.getaddrinfo(
        _HOST, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
    )[0]
    _remaining(deadline)
    with socket.socket(family, kind, proto) as raw:
        _timeout(raw, deadline)
        raw.connect(address)
        peer = context.wrap_socket(
            raw, server_hostname=_HOST, do_handshake_on_connect=False
        )
    try:
        _timeout(peer, deadline)
        peer.do_handshake()
    except BaseException:
        peer.close()
        raise
    return peer


def _send(peer, payload, credential):
    head = (
        f"POST {_PATH} HTTP/1.1\r\n"
        f"Host: {_HOST}\r\n"
        "Content-Type: application/json\r\n"
        "Accept: text/event-stream\r\n"
        "Accept-Encoding: identity\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "Connection: close\r\n"
        f"Authorization: Bearer {credential}\r\n\r\n"
    ).encode("ascii")
    peer.sendall(head + payload)


class _Reader:
    """Read bounded HTTP/1.1 wire bytes with a common absolute deadline."""

    def __init__(self, peer, deadline):
        self.peer = peer
        self.deadline = deadline
        self.pending = bytearray()
        self.received = 0

    def _read(self):
        _require(self.received < _WIRE_LIMIT)
        _timeout(self.peer, self.deadline)
        block = self.peer.recv(min(_READ_SIZE, _WIRE_LIMIT - self.received))
        _require(block)
        self.received += len(block)
        self.pending.extend(block)

    def available(self, limit):
        if not self.pending:
            self._read()
        size = min(limit, len(self.pending))
        value = bytes(self.pending[:size])
        del self.pending[:size]
        return value

    def take(self, size):
        while len(self.pending) < size:
            self._read()
        return self.available(size)

    def through(self, marker, limit):
        while (end := self.pending.find(marker)) < 0:
            _require(len(self.pending) < limit)
            self._read()
        _require(end + len(marker) <= limit)
        value = bytes(self.pending[:end])
        del self.pending[: end + len(marker)]
        return value


def _response_length(reader):
    status, *lines = reader.through(b"\r\n\r\n", _HEAD_LIMIT).split(b"\r\n")
    _require(re.fullmatch(rb"HTTP/1\.1 200(?: [ -~]*)?", status) and len(lines) <= 64)
    framing = {
        "content-type",
        "transfer-encoding",
        "content-length",
        "content-encoding",
    }
    headers = {}
    for line in lines:
        key, colon, value = line.partition(b":")
        _require(
            colon
            and _FIELD.fullmatch(key)
            and not re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", value)
        )
        name = key.decode("ascii").lower()
        _require(name not in ("trailer", "upgrade"))
        if name in framing:
            _require(name not in headers)
            headers[name] = value.strip(b" \t").lower()
    _require(
        headers.get("content-type")
        in (b"text/event-stream", b"text/event-stream; charset=utf-8")
        and headers.get("content-encoding", b"identity") == b"identity"
    )
    if "transfer-encoding" in headers:
        _require(
            headers["transfer-encoding"] == b"chunked"
            and "content-length" not in headers
        )
        return None
    length = headers.get("content-length", b"")
    _require(re.fullmatch(rb"[1-9][0-9]{0,6}", length) and int(length) <= _BODY_LIMIT)
    return int(length)


def _blocks(reader, length):
    remaining = _BODY_LIMIT if length is None else length
    while True:
        if length is None:
            raw = reader.through(b"\r\n", 10)
            _require(re.fullmatch(rb"[0-9A-Fa-f]{1,8}", raw))
            count = int(raw, 16)
        else:
            count = remaining
        if not count:
            # Only the empty terminal chunk is supported, with no trailers.
            _require(length is not None or reader.take(2) == b"\r\n")
            _require(not reader.pending)
            return
        _require(count <= remaining)
        remaining -= count
        while count:
            block = reader.available(count)
            yield block
            count -= len(block)
        _require(length is not None or reader.take(2) == b"\r\n")


def _events(blocks):
    pending = b""
    data = None
    for block in blocks:
        *lines, pending = (pending + block).split(b"\n")
        _require(len(pending) <= _EVENT_LIMIT)
        for raw in lines:
            _require(len(raw) <= _EVENT_LIMIT)
            line = raw.removesuffix(b"\r")
            if line:
                _require(data is None and line.startswith(b"data: "))
                data = line[6:]
            elif data is not None:
                yield data
                data = None
    _require(not pending and data is None)


def _usage(value):
    _require(
        type(value) is dict
        and _USAGE_FIELDS
        <= value.keys()
        <= _USAGE_FIELDS | {"prompt_tokens_details", "completion_tokens_details"}
        and all(
            type(value[key]) is int and 0 <= value[key] <= 1_000_000
            for key in _USAGE_FIELDS
        )
    )
    return {key: value[key] for key in sorted(_USAGE_FIELDS)}


class _Completion:
    """Project just one checked text choice, plus optional token totals."""

    def __init__(self):
        self.identity = None
        self.finished = self.usage = False
        self.text_bytes = 0

    def event(self, raw):
        value = _json(raw)
        _require(
            type(value) is dict
            and value.keys()
            <= {
                "id",
                "object",
                "model",
                "created",
                "choices",
                "usage",
                "service_tier",
                "system_fingerprint",
                "obfuscation",
            }
            and value.get("object") == "chat.completion.chunk"
            and type(value.get("id")) is str
            and _ID.fullmatch(value["id"])
            and type(value.get("model")) is str
            and value["model"] in _REPLY_MODELS
            and type(value.get("created")) is int
            and 0 < value["created"] <= 2**53 - 1
            and type(value.get("choices")) is list
        )
        identity = value["id"], value["model"], value["created"]
        _require(self.identity is None or identity == self.identity)
        self.identity = identity
        result = {key: value[key] for key in ("id", "object", "model", "created")}
        choices = value["choices"]
        if self.finished:
            _require(not self.usage and not choices)
            self.usage = True
            result.update(choices=[], usage=_usage(value.get("usage")))
        else:
            _require(len(choices) == 1 and value.get("usage") is None)
            result["choices"] = [self._choice(choices[0])]
        return b"data: " + _encode(result) + b"\n\n"

    def _choice(self, choice):
        keys = {"index", "delta", "finish_reason"}
        _require(
            type(choice) is dict
            and keys <= choice.keys() <= keys | {"logprobs"}
            and type(choice["index"]) is int
            and choice["index"] == 0
            and choice.get("logprobs") is None
            and (finish := choice["finish_reason"]) in (None, "stop", "length")
            and type(delta := choice["delta"]) is dict
            and delta.keys() <= {"role", "content", "refusal"}
            and delta.get("role", "assistant") == "assistant"
            and delta.get("refusal") is None
        )
        text = delta.get("content")
        _require(text is None or type(text) is str)
        if text is not None:
            self.text_bytes += len(text.encode("utf-8"))
            _require(self.text_bytes <= _TEXT_LIMIT)
        self.finished = finish is not None
        safe_delta = {key: delta[key] for key in ("role", "content") if key in delta}
        return {"index": 0, "delta": safe_delta, "finish_reason": finish}


def _emit(write, frame, deadline):
    _remaining(deadline)
    _require(write(frame, deadline) is True)
    _remaining(deadline)


def _stream(peer, write, deadline):
    reader = _Reader(peer, deadline)
    blocks = _blocks(reader, _response_length(reader))
    completion = _Completion()
    done = False
    emitted = 0
    for count, event in enumerate(_events(blocks), 1):
        _require(not done and count <= 4096)
        if event == b"[DONE]":
            _require(completion.finished and completion.text_bytes)
            done = True
        else:
            frame = completion.event(event)
            emitted += len(frame)
            _require(emitted + len(_DONE_FRAME) <= _BODY_LIMIT)
            _emit(write, frame, deadline)
    _require(done)


def stream_chat_completion(
    body: bytes,
    *,
    credential: str,
    deadline: float,
    revalidate: Callable[[float], bool],
    emit: Callable[[bytes, float], bool],
) -> None:
    """Perform one approved POST from the authorized host caller's process.

    `body` is the complete UTF-8 stock Chat Completions JSON body, up to
    MAX_REQUEST_BYTES, without its HTTP envelope. It must name gpt-4.1-mini
    with stream=true and 1–64 system/user/assistant messages (strings or
    text parts), ending in a nonempty user message. The only optional
    parameters are the output-token limit (up to 2000), include_usage,
    temperature, top_p, and inert tool declarations/choice hints (discarded).
    `credential` is the caller's bare bearer value, supplied in-process.

    Supply an absolute monotonic `deadline` at most MAX_SECONDS ahead.
    Socket operations are also idle-bounded. System CA loading and DNS are
    synchronous before any POST; late setup refuses before dispatch.

    The trusted in-process `revalidate(deadline)` rechecks the caller's
    already-reserved one-shot owner, root, and Send, with no credential or
    request arguments. It must honor the deadline and return exactly True
    only if that same reservation is still current. It runs once after TLS
    setup and before any POST write; it does not create an authorization.
    A result returned after the deadline still refuses before any write.

    `emit` receives one `data: <JSON>\\n\\n` event and that deadline, followed
    by `data: [DONE]\\n\\n` on completion. Events project a single text
    choice and optional token totals, with at most 1 MiB of emitted SSE.
    The sink must honor the deadline and return exactly True only after
    accepting the entire frame. The output has no HTTP envelope or raw
    upstream errors.

    A normal return means verified response framing, local socket closure and
    sink acceptance through [DONE]. ProviderRequestRefused means dispatch
    did not begin. ProviderExchangeUnconfirmed can follow partial delivery
    and does not permit retry. The caller owns Send authority, cancellation,
    pipe EOF/reaping and any uncertainty fencing. This function enforces only
    its own provider request, not guest egress.
    """
    attempted = False
    try:
        now = monotonic()
        _require(
            type(deadline) in (int, float)
            and now < deadline <= now + MAX_SECONDS
            and type(credential) is str
            and 0 < len(credential) <= 512
            and _BEARER.fullmatch(credential)
            and callable(revalidate)
            and callable(emit)
        )
        payload = _request(body)
        with _connect(deadline) as peer:
            _remaining(deadline)
            _require(revalidate(deadline) is True)
            _timeout(peer, deadline)
            attempted = True
            _send(peer, payload, credential)
            _stream(peer, emit, deadline)
        _emit(emit, _DONE_FRAME, deadline)
        return
    except Exception:
        # Leave the exception handler before publishing the fixed failure,
        # so a raw TLS, JSON, recheck, or sink exception is not chained to it.
        pass
    finally:
        del credential
    if attempted:
        raise ProviderExchangeUnconfirmed()
    raise ProviderRequestRefused()
