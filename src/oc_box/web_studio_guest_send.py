"""Bounded HTTP exchanges over one already owned guest relay."""

import re

if __package__:
    from . import (
        web_guest_duplex_worker,
        web_named_native_profile,
        web_studio_send,
    )
else:
    import web_guest_duplex_worker
    import web_named_native_profile
    import web_studio_send


_MAX_COOKIE_BYTES = 4096


def _refuse():
    raise web_studio_send.SendError()


def _check_cookie(cookie):
    """Cookie syntax is not authority; this only keeps it inside its header."""
    if (
        type(cookie) is not str
        or not 0 < len(cookie) <= _MAX_COOKIE_BYTES
        or not cookie.strip(" ")
        or any(not 32 <= ord(char) <= 126 for char in cookie)
    ):
        _refuse()


class _Peer:
    """Bounded HTTP exchange on one already owned OGD pipe pair."""

    def __init__(
        self,
        tunnel,
        binding,
        cookie,
        deadline,
        *,
        check,
        current,
        identity=None,
        auth_header=None,
    ):
        _check_cookie(cookie)
        if auth_header is not None:
            if (
                type(auth_header) is not tuple
                or len(auth_header) != 2
                or auth_header[0] not in ("Authorization", "Cookie")
                or type(auth_header[1]) is not str
                or not auth_header[1]
            ):
                _refuse()
            self._auth_line = f"{auth_header[0]}: {auth_header[1]}"
        else:
            self._auth_line = "Cookie: " + cookie
        self.tunnel = tunnel
        self._binding = binding
        self._cookie = cookie
        self._deadline = deadline
        self._check = check
        self._current = current
        self._identity = identity
        self._pending = None
        self.post_attempted = False

    def _step(self):
        self._check()
        left = web_studio_send._remaining(self._deadline)
        self.tunnel.advance(milliseconds=min(25, int(left * 1000)))

    def open(self):
        self._current()
        self.tunnel.open()
        while not self.tunnel.ready:
            self._step()

    def _recv(self, size):
        while not self._pending:
            self._check()
            block = self.tunnel.receive()
            if block is not None:
                self._pending = memoryview(block)
                break
            if self.tunnel.ended:
                return b""
            self._step()
        result = bytes(self._pending[:size])
        self._pending = self._pending[len(result) :]
        if not self._pending:
            self._pending = None
            self.tunnel.consumed()
        return result

    def query(
        self,
        path,
        *,
        body=None,
        closing=False,
        limit=web_studio_send._MAX_REPLY,
        raw=False,
        form_write=False,
        inbox_write=None,
        inbox_read=False,
    ):
        if self._pending or self.post_attempted:
            _refuse()
        self._current()
        if inbox_write is not None:
            if (
                inbox_write not in ("steer", "delete")
                or body is not None
                or form_write
                or inbox_read
                or raw
                or re.fullmatch(
                    r"/api/session/ses[A-Za-z0-9_-]{1,125}/inbox/msg_[A-Za-z0-9_-]{1,124}",
                    path,
                )
                is None
            ):
                _refuse()
            method = "PATCH" if inbox_write == "steer" else "DELETE"
            if method == "PATCH":
                body = b'{"delivery":"steer"}'
        else:
            method = "POST" if body is not None else "DELETE" if form_write else "GET"
        closing = closing or method != "GET"
        fields = [
            f"{method} {path} HTTP/1.1",
            "Host: " + self._binding.authority,
            "Origin: " + self._binding.origin,
            self._auth_line,
            "Accept: application/json",
            "Accept-Encoding: identity",
            "Connection: " + ("close" if closing else "keep-alive"),
        ]
        if body is not None:
            fields += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
        if inbox_read:
            if (
                method != "GET"
                or re.fullmatch(r"/api/session/ses[A-Za-z0-9_-]{1,125}/inbox", path)
                is None
            ):
                _refuse()
            fields.append("X-OpenCode-Capabilities: experimental-media-uri")
        wire = ("\r\n".join(fields) + "\r\n\r\n").encode("ascii") + (body or b"")
        if len(wire) > web_guest_duplex_worker.MAX_DATA:
            _refuse()
        while self.tunnel._queued_data is not None:
            if self.tunnel.ended:
                _refuse()
            self._step()
        self._current()
        if self.tunnel.ended or not self.tunnel.send(wire):
            _refuse()
        if method != "GET":
            # The next poll can put bytes on the native socket. From here,
            # uncertainty is not grounds for retry or replay.
            self.post_attempted = True
        response = web_studio_send._read_reply(
            self._recv,
            closing=closing,
            limit=limit,
            raw=raw,
            form_origin=self._binding.origin if form_write or inbox_write else None,
        )
        if self._pending:
            _refuse()
        self._current()
        if path == "/api/info" and self._identity is not None:
            ident = self._identity
            info = web_named_native_profile.named_native_info(
                web_named_native_profile.named_native_json(response)
                if raw
                else response,
                ident.version,
                ident.endpoint,
            )
            if info["pid"] != ident.native_pid:
                _refuse()
        return response
