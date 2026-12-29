"""Bounded HTTP framing that live Studio chat runs over one owned pipe pair."""

from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from oc_box import web_studio_guest_send as guest_send
from oc_box import web_studio_send


_COOKIE = "synthetic-direct-native=peer-test"
_BINDING = SimpleNamespace(authority="127.0.0.1:48231", origin="http://127.0.0.1:48231")
_BODY = b'{"ok":true}'


def _reply(connection=b"close"):
    return (
        b"HTTP/1.1 200 OK\r\nConnection: "
        + connection
        + b"\r\nContent-Type: application/json\r\n"
        + f"Content-Length: {len(_BODY)}\r\n\r\n".encode("ascii")
        + _BODY
    )


def _tunnel(*blocks, ready=True):
    tunnel = Mock()
    tunnel.ready, tunnel.ended, tunnel._queued_data = ready, False, None
    pending = list(blocks)

    def receive():
        if pending:
            return pending.pop(0)
        tunnel.ended = True
        return None

    tunnel.receive.side_effect = receive
    return tunnel


def _peer(tunnel, **options):
    options.setdefault("check", lambda: None)
    return guest_send._Peer(
        tunnel,
        _BINDING,
        options.pop("cookie", _COOKIE),
        monotonic() + 2,
        current=lambda: None,
        **options,
    )


class PeerTests(unittest.TestCase):
    def test_post_uses_the_native_cookie_and_is_never_sent_again(self):
        tunnel = _tunnel(_reply())
        peer = _peer(tunnel)

        self.assertEqual(
            peer.query("/api/session/ses_exact/prompt", body=b"{}"), {"ok": True}
        )

        sent = tunnel.send.call_args.args[0]
        self.assertTrue(
            sent.startswith(b"POST /api/session/ses_exact/prompt HTTP/1.1\r\n")
        )
        self.assertIn(b"Host: 127.0.0.1:48231\r\n", sent)
        self.assertIn(b"Cookie: " + _COOKIE.encode("ascii") + b"\r\n", sent)
        self.assertNotIn(b"Authorization:", sent)
        self.assertTrue(peer.post_attempted)
        with self.assertRaises(web_studio_send.SendError):
            peer.query("/api/session/ses_exact/prompt", body=b"{}")
        tunnel.send.assert_called_once()

    def test_reply_split_across_blocks_is_reassembled_and_acknowledged(self):
        reply = _reply(b"keep-alive")
        blocks = (reply[:7], reply[7:40], reply[40:])
        tunnel = _tunnel(*blocks)

        self.assertEqual(_peer(tunnel).query("/api/session"), {"ok": True})

        self.assertEqual(tunnel.consumed.call_count, len(blocks))
        self.assertIn(b"Connection: keep-alive\r\n", tunnel.send.call_args.args[0])

    def test_server_held_authorization_replaces_the_browser_cookie(self):
        tunnel = _tunnel(_reply(b"keep-alive"))
        peer = _peer(tunnel, auth_header=("Authorization", "Basic synthetic"))

        peer.query("/api/session")

        sent = tunnel.send.call_args.args[0]
        self.assertIn(b"Authorization: Basic synthetic\r\n", sent)
        self.assertNotIn(b"Cookie:", sent)

    def test_unusable_cookie_or_header_is_refused_before_any_traffic(self):
        for options in (
            {"cookie": None},
            {"cookie": b"name=value"},
            {"cookie": ""},
            {"cookie": "   "},
            {"cookie": " \t"},
            {"cookie": "name=value\r\nHost: elsewhere"},
            {"cookie": "c=1\r\nAuthorization: Basic pretend"},
            {"cookie": "name=value\x7f"},
            {"cookie": "name=v\u00e4lue"},
            {"cookie": "x" * 4097},
            {
                "cookie": "no\r\nInjected: value",
                "auth_header": ("Authorization", "Basic synthetic"),
            },
            {"auth_header": ("Proxy-Authorization", "synthetic")},
            {"auth_header": ("Authorization", "")},
        ):
            with self.subTest(options=options):
                tunnel = _tunnel()
                with self.assertRaises(web_studio_send.SendError):
                    _peer(tunnel, **options)
                tunnel.send.assert_not_called()

    def test_the_longest_usable_cookie_is_sent_unchanged(self):
        cookie = "n=" + "x" * 4094
        tunnel = _tunnel(_reply(b"keep-alive"))

        _peer(tunnel, cookie=cookie).query("/api/session")

        self.assertIn(
            b"Cookie: " + cookie.encode("ascii") + b"\r\n",
            tunnel.send.call_args.args[0],
        )

    def test_open_polls_until_ready_while_the_caller_stays_current(self):
        tunnel = _tunnel(ready=False)
        tunnel.advance.side_effect = lambda **_: setattr(tunnel, "ready", True)
        check = Mock()

        _peer(tunnel, check=check).open()

        tunnel.open.assert_called_once_with()
        tunnel.advance.assert_called_once()
        check.assert_called_once_with()
