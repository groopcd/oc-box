"""Synthetic native pairing and identity replies."""

import json
import unittest

from oc_box import web_native_pair as pair


VALUE = "K" * 10 + "." + "v" * 42 + "A"
HOST = "workspace.ocbox-app.test:9444"
ENDPOINT = "http://127.0.0.1:51303"
ATTRS = "Max-Age=2592000; Path=/; HttpOnly; SameSite=Lax"
ERROR = r"^Native workspace pairing could not be verified\.$"


def _wire(status, headers, body=b""):
    fields = [f"HTTP/1.1 {status} Synthetic", *[f"{k}: {v}" for k, v in headers]]
    return ("\r\n".join(fields) + "\r\n\r\n").encode() + body


def _json_wire(value, status=200):
    body = json.dumps(value).encode()
    return _wire(
        status,
        [("Content-Type", "application/json"), ("Content-Length", len(body))],
        body,
    )


def _redirect():
    return _wire(
        302,
        [
            ("Location", "/"),
            ("Set-Cookie", f"opencode_session_9444={VALUE}; {ATTRS}"),
            ("Transfer-Encoding", "chunked"),
        ],
        b"0\r\n\r\n",
    )


class NativePairTests(unittest.TestCase):
    def test_cookie_parser_rejects_ambiguous_or_unexpected_wire_contract(self):
        valid = _redirect()
        self.assertEqual(pair._parse_cookie(pair._reply(valid), HOST), VALUE)
        length_framed = valid.replace(
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", b"Content-Length: 0\r\n\r\n"
        )
        self.assertEqual(pair._parse_cookie(pair._reply(length_framed), HOST), VALUE)
        for name, raw in (
            ("wrong status", valid.replace(b" 302 ", b" 301 ")),
            ("absolute redirect", valid.replace(b"Location: /", b"Location: //evil")),
            (
                "more locations",
                valid.replace(b"Location: /", b"Location: /\r\nlocation: /"),
            ),
            (
                "foreign cookie",
                valid.replace(b"opencode_session_9444", b"opencode_session_9443"),
            ),
            (
                "default cookie",
                valid.replace(b"opencode_session_9444", b"opencode_session"),
            ),
            (
                "second cookie",
                valid.replace(b"Location: /", b"Location: /\r\nset-cookie: other=x"),
            ),
            (
                "legacy cookie header",
                valid.replace(b"Location: /", b"Location: /\r\nSet-Cookie2: other=x"),
            ),
            ("duplicate attr", valid.replace(b"HttpOnly;", b"HttpOnly; HttpOnly;")),
            ("domain attr", valid.replace(b"HttpOnly;", b"HttpOnly; Domain=evil;")),
            ("unexpected Secure", valid.replace(b"HttpOnly;", b"HttpOnly; Secure;")),
            ("no HttpOnly", valid.replace(b"HttpOnly; ", b"")),
            ("bad SameSite", valid.replace(b"SameSite=Lax", b"SameSite=None")),
            ("bad max-age", valid.replace(b"2592000", b"99999999")),
            ("tiny max-age", valid.replace(b"2592000", b"60")),
            ("bad path", valid.replace(b"Path=/", b"Path=/nested")),
            ("unsafe value", valid.replace(VALUE.encode(), b"multicookie,other")),
            ("oversized value", valid.replace(VALUE.encode(), b"x" * 512)),
            ("header fold", valid.replace(b"; Path=/", b";\r\n Path=/")),
            ("too many headers", valid.replace(b"Location: /", b"X: " + b"X" * 8192)),
            ("unexpected body", valid.replace(b"0\r\n\r\n", b"1\r\nx\r\n0\r\n\r\n")),
            (
                "invalid framing",
                valid.replace(b"chunked", b"chunked\r\nContent-Length: 0"),
            ),
            ("trailers", valid.replace(b"0\r\n\r\n", b"0\r\nX-Trace: secret\r\n\r\n")),
        ):
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(pair.NativePairError, ERROR),
            ):
                pair._parse_cookie(pair._reply(raw), HOST)

    def test_identity_requires_the_exact_release_and_endpoint(self):
        info = {
            "version": "2.3.2",
            "pid": 141,
            "hostname": "private-native-hostname",
            "urls": [ENDPOINT],
            "paths": {"tmp": "/synthetic/private-native-tmp"},
            "capabilities": {"persistentPty": True},
        }
        reply = pair._reply(_json_wire(info))
        self.assertEqual(pair._identity(reply, ENDPOINT, "2.3.2"), info)
        for raw, endpoint, version in (
            (_json_wire(info), ENDPOINT, "2.4.1"),
            (_json_wire(info), "http://127.0.0.1:51304", "2.3.2"),
            (_json_wire(info, 401), ENDPOINT, "2.3.2"),
        ):
            with self.assertRaisesRegex(pair.NativePairError, ERROR):
                pair._identity(pair._reply(raw), endpoint, version)


if __name__ == "__main__":
    unittest.main()
