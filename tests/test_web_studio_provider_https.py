"""Synthetic, in-memory coverage for the unserved host provider transport."""

import json
import socket
import ssl
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from oc_box import web_studio_provider_https as https


_CREDENTIAL = "synthetic-inert-marker"
_PRIVATE = "synthetic-upstream-detail"
_DONE = b"data: [DONE]\n\n"


def _request(**overrides):
    return json.dumps(
        {
            "model": "gpt-4.1-mini",
            "stream": True,
            "messages": [
                {"role": "system", "content": "Synthetic system text"},
                {"role": "assistant", "content": "Synthetic earlier reply"},
                {"role": "user", "content": [{"type": "text", "text": "café"}]},
            ],
        }
        | overrides
    ).encode()


def _event(**fields):
    return (
        b"data: "
        + json.dumps(
            {
                "object": "chat.completion.chunk",
                "id": "chatcmpl-synthetic",
                "model": "gpt-4.1-mini-2025-04-14",
                "created": 12345,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": "café"},
                        "finish_reason": None,
                        "logprobs": None,
                    },
                ],
            }
            | fields,
            ensure_ascii=False,
        ).encode()
        + b"\n\n"
    )


_TEXT = _event(system_fingerprint=_PRIVATE, obfuscation=_PRIVATE, usage=None)
_STOP = _event(choices=[{"index": 0, "delta": {}, "finish_reason": "stop"}])
_USAGE = _event(
    choices=[],
    usage={"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
)
_HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"


def _chunked(*parts, ending=b"0\r\n\r\n"):
    return (
        _HEAD
        + b"Transfer-Encoding: chunked\r\n\r\n"
        + b"".join(f"{len(part):x}\r\n".encode() + part + b"\r\n" for part in parts)
        + ending
    )


def _length(body):
    return _HEAD + f"Content-Length: {len(body)}\r\n\r\n".encode() + body


class _Peer:
    def __init__(self, data, fragment=31):
        self.pending = data
        self.fragment = fragment
        self.sent = []
        self.timeouts = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True

    def settimeout(self, value):
        self.timeouts.append(value)

    def sendall(self, value):
        self.sent.append(value)

    def recv(self, size):
        size = min(size, self.fragment)
        data, self.pending = self.pending[:size], self.pending[size:]
        return data


class ReviewedProviderHttpsTests(unittest.TestCase):
    def test_fixed_post_and_incremental_projected_reply(self):
        for wire in (
            _chunked(_TEXT[:79], _TEXT[79:] + _STOP, _USAGE, _DONE),
            _length(_TEXT + _STOP + _USAGE + _DONE),
        ):
            with self.subTest(chunked=wire.startswith(_HEAD + b"Transfer-Encoding")):
                peer = _Peer(wire)
                frames = []
                deadline = monotonic() + 10

                def check_reservation(until):
                    self.assertEqual(until, deadline)
                    connect.assert_called_once_with(deadline)
                    self.assertFalse(peer.sent)
                    return True

                revalidate = MagicMock(side_effect=check_reservation)

                def emit(frame, until):
                    self.assertEqual(until, deadline)
                    if not frames:
                        self.assertTrue(peer.pending, "first frame should stream early")
                    if frame == _DONE:
                        self.assertTrue(peer.closed)
                    frames.append(frame)
                    return True

                with patch.object(https, "_connect", return_value=peer) as connect:
                    result = https.stream_chat_completion(
                        _request(
                            store=False,
                            tools=[
                                {"type": "function", "function": {"name": _PRIVATE}}
                            ],
                            tool_choice="auto",
                            max_tokens=125,
                            stream_options={"include_usage": True},
                        ),
                        credential=_CREDENTIAL,
                        deadline=deadline,
                        revalidate=revalidate,
                        emit=emit,
                    )
                self.assertIsNone(result)
                connect.assert_called_once_with(deadline)
                revalidate.assert_called_once_with(deadline)
                (request,) = peer.sent
                head, body = request.split(b"\r\n\r\n")
                self.assertEqual(
                    head.split(b"\r\n"),
                    [
                        b"POST /v1/chat/completions HTTP/1.1",
                        b"Host: api.openai.com",
                        b"Content-Type: application/json",
                        b"Accept: text/event-stream",
                        b"Accept-Encoding: identity",
                        f"Content-Length: {len(body)}".encode(),
                        b"Connection: close",
                        f"Authorization: Bearer {_CREDENTIAL}".encode(),
                    ],
                )
                value = json.loads(body)
                self.assertEqual(value["model"], "gpt-4.1-mini")
                self.assertIs(value["store"], False)
                self.assertEqual(
                    value["messages"][-1], {"role": "user", "content": "café"}
                )
                self.assertEqual(value["max_completion_tokens"], 125)
                self.assertEqual(value["stream_options"], {"include_usage": True})
                self.assertNotIn(_PRIVATE.encode(), body)
                self.assertNotIn("tool_choice", value)
                self.assertNotIn(_CREDENTIAL.encode(), body + b"".join(frames))
                self.assertNotIn(_PRIVATE.encode(), b"".join(frames))
                self.assertEqual(len(frames), 4)
                text, stop, usage = [json.loads(frame[6:]) for frame in frames[:-1]]
                self.assertEqual(text["choices"][0]["delta"]["content"], "café")
                self.assertEqual(stop["choices"][0]["finish_reason"], "stop")
                self.assertEqual(usage["usage"]["total_tokens"], 3)
                self.assertEqual(frames[-1], _DONE)
                self.assertTrue(all(0 < value <= 10 for value in peer.timeouts))

    def test_out_of_profile_requests_do_not_connect(self):
        cases = {
            "model snapshot as input": _request(model="gpt-4.1-mini-2025-04-14"),
            "not a stream": _request(stream=1),
            "storage enabled": _request(store=True),
            "invalid storage control": _request(store=0),
            "URL override": _request(base_url="https://synthetic.invalid"),
            "caller headers": _request(headers={"authorization": _PRIVATE}),
            "tool invocation": _request(tool_choice={"type": "function"}),
            "tool delta in history": _request(
                messages=[{"role": "assistant", "content": "", "tool_calls": []}]
            ),
            "multimodal content": _request(
                messages=[{"role": "user", "content": [{"type": "image_url"}]}]
            ),
            "large output": _request(max_completion_tokens=2001),
            "ambiguous output": _request(max_tokens=10, max_completion_tokens=10),
            "duplicate key": _request()[:-1] + b',"model":"gpt-4.1-mini"}',
            "nonfinite": _request()[:-1] + b',"temperature":1e999}',
            "size": b" " * (https.MAX_REQUEST_BYTES + 1),
        }
        revalidate = MagicMock(return_value=True)
        with patch.object(https, "_connect") as connect:
            for name, body in cases.items():
                with (
                    self.subTest(name=name),
                    self.assertRaises(https.ProviderRequestRefused),
                ):
                    https.stream_chat_completion(
                        body,
                        credential=_CREDENTIAL,
                        deadline=monotonic() + 10,
                        revalidate=revalidate,
                        emit=lambda *_: True,
                    )
            for credential, deadline in (
                ("synthetic\r\nInjected: true", monotonic() + 10),
                ("", monotonic() + 10),
                (_CREDENTIAL, monotonic() - 1),
                (_CREDENTIAL, monotonic() + https.MAX_SECONDS + 1),
            ):
                with self.assertRaises(https.ProviderRequestRefused):
                    https.stream_chat_completion(
                        _request(),
                        credential=credential,
                        deadline=deadline,
                        revalidate=revalidate,
                        emit=lambda *_: True,
                    )
            connect.assert_not_called()
        revalidate.assert_not_called()

    def test_failed_or_late_revalidation_closes_without_a_post(self):
        deadline = 101.0
        now = 100.0

        def finish_late(_):
            nonlocal now
            now = deadline
            return True

        for name, result, failure, expected in (
            ("stale", False, None, https.ProviderRequestRefused),
            ("truthy", 1, None, https.ProviderRequestRefused),
            ("error", None, OSError(_PRIVATE), https.ProviderRequestRefused),
            ("late", None, finish_late, https.ProviderRequestRefused),
            ("interrupted", None, KeyboardInterrupt(), KeyboardInterrupt),
        ):
            now = 100.0
            peer = _Peer(b"")
            revalidate = MagicMock(return_value=result, side_effect=failure)
            emit = MagicMock(return_value=True)
            with (
                self.subTest(name=name),
                patch.object(https, "monotonic", side_effect=lambda: now),
                patch.object(https, "_connect", return_value=peer) as connect,
                self.assertRaises(expected) as error,
            ):
                https.stream_chat_completion(
                    _request(),
                    credential=_CREDENTIAL,
                    deadline=deadline,
                    revalidate=revalidate,
                    emit=emit,
                )
            connect.assert_called_once_with(deadline)
            revalidate.assert_called_once_with(deadline)
            self.assertTrue(peer.closed)
            self.assertFalse(peer.sent)
            emit.assert_not_called()
            self.assertNotIn(_PRIVATE, str(error.exception))
            self.assertIsNone(error.exception.__context__)

    def test_redirect_errors_and_invalid_streams_never_complete_or_replay(self):
        cases = {
            "redirect": (
                b"HTTP/1.1 307 Temporary Redirect\r\n"
                b"Location: https://synthetic.invalid\r\n\r\n" + _PRIVATE.encode()
            ),
            "API error": b"HTTP/1.1 429 Rate Limited\r\n\r\n" + _PRIVATE.encode(),
            "missing terminal event": _length(_TEXT + _STOP),
            "truncated HTTP chunk": _chunked(_TEXT, _STOP, _DONE, ending=b"0\r\n"),
            "extra event": _chunked(_TEXT, _STOP, _DONE, _TEXT),
            "unbounded length": _HEAD + b"Content-Length: 9999999\r\n\r\n",
            "ambiguous framing": _HEAD + b"Transfer-Encoding: chunked\r\n"
            b"Content-Length: 2\r\n\r\n0\r\n\r\n",
            "compressed stream": _HEAD + b"Content-Encoding: gzip\r\n"
            b"Content-Length: 2\r\n\r\n" + _PRIVATE.encode(),
            "SSE error payload": _chunked(
                _TEXT, b'data: {"error":"' + _PRIVATE.encode() + b'"}\n\n'
            ),
            "tool response": _chunked(
                _event(
                    choices=[
                        {"index": 0, "delta": {"tool_calls": []}, "finish_reason": None}
                    ]
                )
            ),
            "changed model": _chunked(_TEXT, _event(model="gpt-4.1"), _DONE),
            "event too long": _chunked(b"data: " + b"a" * (16 * 1024) + b"\n\n"),
        }
        for name, wire in cases.items():
            peer = _Peer(wire)
            frames = []

            def emit(frame, _):
                frames.append(frame)
                return True

            with (
                self.subTest(name=name),
                patch.object(https, "_connect", return_value=peer) as connect,
            ):
                with self.assertRaises(https.ProviderExchangeUnconfirmed) as error:
                    https.stream_chat_completion(
                        _request(),
                        credential=_CREDENTIAL,
                        deadline=monotonic() + 10,
                        revalidate=lambda _: True,
                        emit=emit,
                    )
                connect.assert_called_once()
                self.assertEqual(len(peer.sent), 1)
                self.assertTrue(peer.closed)
                self.assertNotIn(_DONE, frames)
                self.assertNotIn(_PRIVATE.encode(), b"".join(frames))
                self.assertNotIn(_PRIVATE, str(error.exception))
                self.assertIsNone(error.exception.__context__)

    def test_write_refusal_and_sink_error_close_after_partial_dispatch(self):
        def broken_sink(*_):
            raise OSError(_PRIVATE)

        for emit in (lambda *_: False, broken_sink):
            peer = _Peer(_chunked(_TEXT, _STOP, _DONE))
            with patch.object(https, "_connect", return_value=peer) as connect:
                with self.assertRaises(https.ProviderExchangeUnconfirmed) as error:
                    https.stream_chat_completion(
                        _request(),
                        credential=_CREDENTIAL,
                        deadline=monotonic() + 10,
                        revalidate=lambda _: True,
                        emit=emit,
                    )
                self.assertNotIn(_PRIVATE, str(error.exception))
                self.assertIsNone(error.exception.__context__)
                connect.assert_called_once()
                self.assertTrue(peer.closed)
                self.assertTrue(peer.pending)

    def test_absolute_deadline_stops_a_trickling_response(self):
        peer = _Peer(_length(_TEXT + _STOP + _DONE))
        now = 100.0
        read = peer.recv

        def trickle(size):
            nonlocal now
            now += 0.25
            return read(size)

        with (
            patch.object(https, "monotonic", side_effect=lambda: now),
            patch.object(https, "_connect", return_value=peer),
            patch.object(peer, "recv", side_effect=trickle),
            self.assertRaises(https.ProviderExchangeUnconfirmed),
        ):
            https.stream_chat_completion(
                _request(),
                credential=_CREDENTIAL,
                deadline=101.0,
                revalidate=lambda _: True,
                emit=lambda *_: self.fail("expired exchange must not emit anything"),
            )
        self.assertEqual(len(peer.sent), 1)
        self.assertTrue(peer.closed)
        self.assertTrue(peer.pending)
        self.assertEqual(peer.timeouts[-4:], [1.0, 0.75, 0.5, 0.25])

    def test_tls_verifies_fixed_hostname_before_any_request_is_written(self):
        address = ("192.0.2.1", 443)
        addresses = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", address),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.0.2.2", 443),
            ),
        ]
        paths = SimpleNamespace(
            openssl_cafile="/synthetic/platform-ca",
            openssl_capath="/synthetic/platform-ca-dir",
            cafile="/synthetic/ambient-ca",
            capath="/synthetic/ambient-ca-dir",
        )
        raw, tls, context = MagicMock(), MagicMock(), MagicMock()
        raw.__enter__.return_value = raw
        context.wrap_socket.return_value = tls
        tls.do_handshake.side_effect = ssl.SSLCertVerificationError(_PRIVATE)
        revalidate = MagicMock(return_value=True)
        with (
            patch.object(https.ssl, "SSLContext", return_value=context) as make_tls,
            patch.object(https.ssl, "get_default_verify_paths", return_value=paths),
            patch.object(https.os.path, "isfile", return_value=True),
            patch.object(https.os.path, "isdir", return_value=True),
            patch.object(
                https.socket, "getaddrinfo", return_value=addresses
            ) as resolve,
            patch.object(https.socket, "socket", return_value=raw) as connect,
            self.assertRaises(https.ProviderRequestRefused) as error,
        ):
            https.stream_chat_completion(
                _request(),
                credential=_CREDENTIAL,
                deadline=monotonic() + 10,
                revalidate=revalidate,
                emit=lambda *_: self.fail("TLS failure must not emit anything"),
            )
        make_tls.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        context.set_alpn_protocols.assert_called_once_with(["http/1.1"])
        context.load_verify_locations.assert_called_once_with(
            cafile=paths.openssl_cafile, capath=paths.openssl_capath
        )
        resolve.assert_called_once_with(
            "api.openai.com", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        )
        connect.assert_called_once_with(
            socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP
        )
        raw.connect.assert_called_once_with(address)
        context.wrap_socket.assert_called_once_with(
            raw, server_hostname="api.openai.com", do_handshake_on_connect=False
        )
        tls.do_handshake.assert_called_once_with()
        revalidate.assert_not_called()
        tls.sendall.assert_not_called()
        tls.close.assert_called_once_with()
        self.assertNotIn(_PRIVATE, str(error.exception))
        self.assertIsNone(error.exception.__context__)
