"""Fixture-only OpenCode 2.4.1 single-turn provider and guest pipe protocol."""

import fcntl
import json
import math
import os
import re
import resource
import select
import socket
import stat
import struct
import sys
from time import monotonic


SEND_TEXT = "Synthetic Studio browser Send: café <literal>"
REPLY_TEXT = "Synthetic browser Send received."
MODEL = "gpt-studio-browser-fixture"
GUEST_SESSION = "ses_managed_guest_fixture"
GUEST_PORT = 38971
_KEY = "synthetic-not-a-credential"
_HOST = "127.0.0.1"
_BODY_LIMIT = 128 * 1024
_HEAD_LIMIT = 16 * 1024
_REFUSAL = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_PROTOCOL = "studio-guest-provider-v1"
_FINISH = b"FINISH\n"
_LIFETIME = 90


class FixtureRefusal(ValueError):
    pass


class ReplyUnconfirmed(ValueError):
    """Some reply bytes may already have reached the peer."""


def require(ok, message):
    if not ok:
        raise FixtureRefusal(message)


def _json(payload):
    def unique(pairs):
        result = dict(pairs)
        require(
            len(result) == len(pairs),
            "Synthetic provider received duplicate JSON fields.",
        )
        return result

    def finite(value):
        result = float(value)
        require(
            math.isfinite(result), "Synthetic provider received a nonfinite number."
        )
        return result

    return json.loads(
        payload.decode("utf-8"),
        object_pairs_hook=unique,
        parse_constant=finite,
        parse_float=finite,
    )


def _remaining(end):
    wait = end - monotonic()
    require(wait > 0, "Synthetic provider deadline expired.")
    return wait


def _read_request(socket_, authority, end):
    def recv(size):
        socket_.settimeout(_remaining(end))
        data = socket_.recv(size)
        require(data, "Synthetic provider request ended before its declared length.")
        return data

    pending = bytearray()
    while (boundary := pending.find(b"\r\n\r\n")) < 0:
        require(len(pending) < _HEAD_LIMIT, "Synthetic provider headers exceed limit.")
        pending.extend(recv(min(4096, _HEAD_LIMIT - len(pending))))
    start, *lines = bytes(pending[:boundary]).split(b"\r\n")
    require(
        start == b"POST /v1/chat/completions HTTP/1.1" and len(lines) <= 48,
        "Synthetic provider received an unexpected method or route.",
    )
    fields = {}
    for line in lines:
        key, colon, value = line.partition(b":")
        key = key.lower()
        require(
            colon and re.fullmatch(rb"[a-z0-9-]{1,64}", key) and key not in fields,
            "Synthetic provider received ambiguous headers.",
        )
        fields[key] = value.strip(b" ")
    length = fields.get(b"content-length", b"")
    require(
        fields.get(b"host") == authority.encode("ascii")
        and fields.get(b"authorization") == ("Bearer " + _KEY).encode("ascii")
        and fields.get(b"content-type") == b"application/json"
        and not {b"transfer-encoding", b"content-encoding", b"upgrade", b"expect"}
        & fields.keys()
        and re.fullmatch(rb"[1-9][0-9]{0,5}", length)
        and 0 < (size := int(length)) <= _BODY_LIMIT,
        "Synthetic provider request framing or scope changed.",
    )
    body = pending[boundary + 4 :]
    require(len(body) <= size, "Synthetic provider received surplus bytes.")
    while len(body) < size:
        body.extend(recv(min(4096, size - len(body))))
    return _json(bytes(body))


def _message_text(message):
    require(
        not {"tool_calls", "function_call", "tool_call_id"} & message.keys(),
        "Synthetic provider received a tool call or result.",
    )
    text = message.get("content")
    if type(text) is str:
        return text
    require(
        type(text) is list
        and all(
            type(part) is dict
            and part.get("type") == "text"
            and type(part.get("text")) is str
            for part in text
        ),
        "Synthetic provider received non-text input.",
    )
    return "".join(part["text"] for part in text)


def _validate_prompt(value, seed_text):
    require(
        type(value) is dict
        and value.get("model") == MODEL
        and value.get("stream") is True,
        "Synthetic provider received an unexpected model or stream profile.",
    )
    # Native 2.4.1 can advertise bounded tool declarations even with tools
    # denied. Declarations are ignored; calls and results are never admitted.
    tools = value.get("tools", [])
    require(
        type(tools) is list
        and len(tools) <= 64
        and all(type(item) is dict and item.get("type") == "function" for item in tools)
        and value.get("tool_choice") in (None, "none", "auto"),
        "Synthetic provider received an unexpected tool declaration.",
    )
    messages = value.get("messages")
    require(
        type(messages) is list
        and 1 <= len(messages) <= 16
        and all(
            type(msg) is dict and msg.get("role") in ("system", "user")
            for msg in messages
        )
        and messages[-1].get("role") == "user",
        "Synthetic provider received an unexpected turn shape.",
    )
    texts = []
    for msg in messages:
        text = _message_text(msg)
        if msg["role"] == "user":
            texts.append(text)
    require(
        texts == [seed_text, SEND_TEXT],
        "Synthetic provider did not receive exactly the selected fixture's two user messages.",
    )


def _reply_wire():
    chunks = []
    for delta, finish in (
        ({"role": "assistant", "content": REPLY_TEXT}, None),
        ({}, "stop"),
    ):
        chunks.append(
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-studio-browser-fixture",
                    "object": "chat.completion.chunk",
                    "model": MODEL,
                    "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
                    "usage": {
                        "prompt_tokens": 1,
                        "completion_tokens": 1,
                        "total_tokens": 2,
                    },
                },
                separators=(",", ":"),
            )
            + "\n\n"
        )
    payload = ("".join(chunks) + "data: [DONE]\n\n").encode("ascii")
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n"
        + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
        + payload
    )


def answer(peer, authority, seed_text, deadline):
    _validate_prompt(
        _read_request(peer, authority, min(deadline, monotonic() + 3)), seed_text
    )
    try:
        peer.settimeout(min(1, _remaining(deadline)))
        peer.sendall(_reply_wire())
    except (OSError, FixtureRefusal):
        raise ReplyUnconfirmed() from None


def refuse(peer, deadline):
    try:
        peer.settimeout(min(1, _remaining(deadline)))
        peer.sendall(_REFUSAL)
    except (OSError, FixtureRefusal):
        pass


def provider_config(base, port):
    require(
        type(port) is int and 1 <= port <= 65535, "Invalid synthetic provider port."
    )
    return base | {
        "model": "fixture/" + MODEL,
        "warming": False,
        "lsp": False,
        "providers": {
            "fixture": {
                "package": "@opencode/ai/providers/openai-compatible",
                "settings": {"baseURL": f"http://{_HOST}:{port}/v1", "apiKey": _KEY},
                "models": {
                    MODEL: {
                        "name": "Synthetic Studio browser Send",
                        "limit": {"context": 32000, "output": 2000},
                        "capabilities": {
                            "tools": False,
                            "input": ["text"],
                            "output": ["text"],
                        },
                    }
                },
            }
        },
        "policies": base["policies"]
        + [
            {"action": "provider.use", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "fixture", "effect": "allow"},
            {"action": "tool.use", "resource": "*", "effect": "deny"},
        ],
    }


def guest_config(base):
    """Same fixture-only config as the browser smoke, fixed to guest loopback."""
    return provider_config(base, GUEST_PORT)


def _guest_guard():
    require(
        len(sys.argv) == 1
        and sys.flags.isolated
        and sys.flags.no_site
        and sys.dont_write_bytecode,
        "Synthetic guest provider requires isolated Python and no arguments.",
    )
    control, report = os.fstat(0), os.fstat(1)
    require(
        stat.S_ISFIFO(control.st_mode)
        and stat.S_ISFIFO(report.st_mode)
        and (control.st_dev, control.st_ino) != (report.st_dev, report.st_ino),
        "Synthetic guest provider requires separate control and response pipes.",
    )
    require(
        [name for _, name in socket.if_nameindex()] == ["lo"],
        "Synthetic guest provider requires loopback only.",
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        flags = fcntl.ioctl(probe, 0x8913, struct.pack("16s24x", b"lo"))  # SIOCGIFFLAGS
        require(struct.unpack_from("H", flags, 16)[0] & 1, "Fixture loopback is down.")


def _frame(event, **fields):
    data = (
        json.dumps(
            {"protocol": _PROTOCOL, "event": event, **fields}, separators=(",", ":")
        )
        + "\n"
    ).encode("ascii")
    # Two short messages on an original private pipe; never wait for a reader.
    require(
        len(data) <= 256 and os.write(1, data) == len(data),
        "Fixture report unavailable.",
    )


def _serve(listener, deadline):
    requests = completed = 0
    control = b""
    try:
        while True:
            ready, _, _ = select.select([0, listener], [], [], _remaining(deadline))
            if not ready:
                break
            if 0 in ready:
                block = os.read(0, len(_FINISH) + 1 - len(control))
                if not block:
                    if control == _FINISH and requests == completed == 1:
                        # Observe any already queued second connection before
                        # closing admission. A later connect cannot be served.
                        try:
                            peer, _ = listener.accept()
                        except BlockingIOError:
                            return "complete", requests, completed
                        with peer:
                            return "refused", requests + 1, completed
                    break  # Parent loss or a finish before the required turn.
                control += block
                if not _FINISH.startswith(control):
                    return "refused", requests, completed
            if listener in ready:
                peer, _ = listener.accept()
                with peer:
                    requests += 1
                    try:
                        require(
                            requests == 1,
                            "Synthetic provider received a second request.",
                        )
                        answer(
                            peer,
                            f"{_HOST}:{GUEST_PORT}",
                            "SYNTHETIC_" + GUEST_SESSION,
                            deadline,
                        )
                    except ReplyUnconfirmed:
                        return "incomplete", requests, completed
                    except Exception:
                        refuse(peer, deadline)
                        return "refused", requests, completed
                    completed += 1
    except (OSError, FixtureRefusal, KeyboardInterrupt):
        pass
    return "incomplete", requests, completed


def main():
    try:
        _guest_guard()
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.set_blocking(1, False)
        deadline = monotonic() + _LIFETIME
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((_HOST, GUEST_PORT))
            listener.listen(2)
            listener.setblocking(False)
            _frame("ready", port=GUEST_PORT)
            status, requests, completed = _serve(listener, deadline)
        _frame("result", status=status, requests=requests, completed=completed)
        return 0 if status == "complete" else 1
    except (Exception, KeyboardInterrupt):
        # No tool, filesystem, HTTP diagnostics, prompts or raw errors here.
        return 1


if __name__ == "__main__":
    sys.exit(main())
