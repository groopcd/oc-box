"""Child donor for already independently admitted Studio fixture providers.

No launcher or standalone entry. The reviewed guest bootstrap must retain the
original private stdin/stdout pipes and hand over its already bound listener
and one fixed role. This module does not select or grant that admission.
"""

from hashlib import sha256
import json
import os
import resource
import select
import socket
from time import monotonic

import studio_fixture_provider as legacy

from . import provider_role_wire as wire


def _answer(peer, scope, deadline):
    parsed = legacy._read_request(
        peer, f"{legacy._HOST}:{legacy.GUEST_PORT}", min(deadline, monotonic() + 3)
    )
    request = wire.check_request(
        parsed, role=scope.role, root=scope.root, expected=scope.transcript
    )
    content = scope.reply.encode("utf-8")
    chunks = []
    for delta, finish in (
        ({"role": "assistant", "content": content.decode("utf-8")}, None),
        ({}, "stop"),
    ):
        row = {
            "id": "chatcmpl-studio-browser-fixture",
            "object": "chat.completion.chunk",
            "model": legacy.MODEL,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        chunks.append(
            b"data: " + json.dumps(row, separators=(",", ":")).encode("ascii") + b"\n\n"
        )
    payload = b"".join(chunks) + b"data: [DONE]\n\n"
    response = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n"
        + f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
        + payload
    )
    peer.settimeout(min(1, legacy._remaining(deadline)))
    peer.sendall(response)
    # No proof survives a partial/failed write. Hash the exact UTF-8 content
    # encoded into the completed SSE response, never a predicted reply receipt.
    return request, sha256(content).hexdigest()


def _serve(listener, scope, deadline):
    completed = None
    finish = b""
    while True:
        readable, _, _ = select.select(
            [0, listener], [], [], legacy._remaining(deadline)
        )
        wire.require(readable)
        if 0 in readable:
            part = os.read(0, len(legacy._FINISH) + 1 - len(finish))
            wire.require(completed is not None)
            if not part:
                wire.require(finish == legacy._FINISH)
                try:
                    extra, _ = listener.accept()
                except BlockingIOError:
                    return completed
                with extra:
                    wire.require(False)
            finish += part
            wire.require(legacy._FINISH.startswith(finish))
        if listener in readable:
            peer, address = listener.accept()
            with peer:
                wire.require(
                    completed is None and not finish and address[0] == legacy._HOST
                )
                completed = _answer(peer, scope, deadline)


def _pipe_stamp(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def _report(frame, original, deadline):
    wire.require(tuple(_pipe_stamp(fd) for fd in (0, 1)) == original)
    legacy._remaining(deadline)
    wire.require(os.write(1, frame) == len(frame))


def serve_admitted(listener, *, role, deadline):
    """Run one private single-request child and return its measured exit code."""
    try:
        scope = wire.profile(role)
        now = monotonic()
        wire.require(
            type(deadline) in (float, int)
            and now < deadline <= now + legacy._LIFETIME
            and type(listener) is socket.socket
            and listener.family == socket.AF_INET
            and listener.type == socket.SOCK_STREAM
            and listener.getsockname() == (legacy._HOST, legacy.GUEST_PORT)
            and not listener.getblocking()
            and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
        )
        with listener:
            legacy._guest_guard()
            original = tuple(_pipe_stamp(fd) for fd in (0, 1))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            os.set_blocking(1, False)
            _report(wire.ready_frame(scope), original, deadline)
            request, reply = _serve(listener, scope, deadline)
        _report(wire.result_frame(scope, request, reply), original, deadline)
        return 0
    except (Exception, KeyboardInterrupt):
        return 1  # No evidence or raw diagnostics on refusal/uncertainty.
