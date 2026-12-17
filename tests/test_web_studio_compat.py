"""Tests for capability-based OpenCode 2.4.x / 2.5.x / future 2.x Studio compatibility."""

import base64
import hashlib
import json
import os
import tempfile
import unittest

from oc_box import (
    web_manager_ingress as ingress,
    web_manager_native_events as events,
    web_manager_native_pair as pair,
    web_native_pair as native_pair,
    web_studio_compat as compat,
)


class StudioCompatTests(unittest.TestCase):
    def test_version_admission_accepts_any_canonical_stable_v2_only(self):
        for ok in (
            "2.0.0",
            "2.2.6",
            "2.3.2",
            "2.4.0",
            "2.4.1",
            "2.4.2",
            "2.4.6",
            "2.5.0",
            "2.5.1",
            "2.10.0",
        ):
            self.assertTrue(compat.is_supported_studio_version(ok), ok)
            self.assertTrue(compat.is_supported_named_native_version(ok), ok)
        for bad in (
            None,
            "",
            "1.19.5",
            "2.4.1-dev",
            "2.5.0-rc1",
            "v2.5.0",
            "3.0.0",
            "2.04.1",
        ):
            self.assertFalse(compat.is_supported_studio_version(bad), repr(bad))

    def test_cookie_attributes_accept_24x_and_25x_max_age_and_refuse_unsafe(self):
        self.assertTrue(
            compat.validate_cookie_attributes(
                {"max-age=2592000", "path=/", "httponly", "samesite=lax"}
            )
        )
        self.assertTrue(
            compat.validate_cookie_attributes(
                {"max-age=34560000", "path=/", "httponly", "samesite=lax"}
            )
        )
        for bad in (
            {"max-age=0", "path=/", "httponly", "samesite=lax"},
            {"max-age=60", "path=/", "httponly", "samesite=lax"},
            {"max-age=34560001", "path=/", "httponly", "samesite=lax"},
            {"max-age=2592000", "path=/", "httponly", "samesite=none"},
            {"max-age=2592000", "path=/", "samesite=lax"},
            {"max-age=2592000", "path=/", "httponly", "samesite=lax", "domain=evil"},
        ):
            self.assertFalse(compat.validate_cookie_attributes(bad), bad)

    def test_sse_server_connected_accepts_empty_and_250_stream_uuid(self):
        self.assertTrue(compat.validate_sse_connected_data({}))
        self.assertTrue(
            compat.validate_sse_connected_data(
                {"stream": "12345678-1234-4123-8123-123456789abc"}
            )
        )
        for bad in (
            {"stream": "not-a-uuid"},
            {"stream": "12345678-1234-4123-8123-123456789abc", "extra": 1},
            {"other": "x"},
            [],
        ):
            self.assertFalse(compat.validate_sse_connected_data(bad), bad)

    def test_rune_events_keep_only_the_selected_session_across_fragments(self):
        head = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            b"Transfer-Encoding: chunked\r\nCache-Control: no-cache, no-transform\r\n"
            b"X-Accel-Buffering: no\r\nX-Content-Type-Options: nosniff\r\n\r\n"
        )
        connected = (
            b'data: {"id":"evt_fixture","type":"server.connected","data":{}}\n\n'
        )
        heartbeat = b": heartbeat\n\n"

        def event(kind, session, title, **fields):
            value = {
                "type": kind,
                "data": {"sessionID": session, "title": title},
                **fields,
            }
            return b"data: " + json.dumps(value).encode("ascii") + b"\n\n"

        chosen = event("session.renamed", "ses_chosen", "visible before move")
        payload = b"".join(
            (
                connected,
                event("session.renamed", "ses_other", "other transcript"),
                event("credential.updated", "ses_chosen", "workspace event"),
                event("session.renamed", "ses_chosen", "synthetic-private-token"),
                event(
                    "session.renamed",
                    "ses_chosen",
                    "other directory",
                    location={"directory": "/other"},
                ),
                event(
                    "session.renamed",
                    "ses_chosen",
                    "other aggregate",
                    durable={"aggregateID": "ses_other"},
                ),
                chosen,
                event("session.moved", "ses_chosen", "scope retired"),
                event("session.renamed", "ses_chosen", "after move"),
                heartbeat,
            )
        )
        wire = (
            head
            + b"".join(
                f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n"
                for part in (payload[:67], payload[67:243], payload[243:])
            )
            + b"0\r\n\r\n"
        )
        response = events._Response(
            "http://native.example.invalid",
            events._SelectedEvents(
                "ses_chosen", "/project", (b"synthetic-private-token",)
            ),
        )
        result = b"".join(
            response.feed(wire[i : i + 13]) or b"" for i in range(0, len(wire), 13)
        )
        self.assertTrue(response.chunks.ended)
        self.assertTrue(result.startswith(head))
        self.assertEqual(
            compat.decode_chunked_body(result[len(head) :]),
            connected + chosen + heartbeat,
        )

    def test_dynamic_stock_csp_and_inline_script_hash_validation(self):
        inline = b"window.__oc = 1;"
        h = base64.b64encode(hashlib.sha256(inline).digest()).decode("ascii")
        html = b"<!doctype html><html><script>" + inline + b"</script></html>"
        csp = (
            "default-src 'self'; "
            f"script-src 'self' 'wasm-unsafe-eval' 'sha256-{h}'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: https: blob:; "
            "font-src 'self' data:; "
            "media-src 'self' data: blob:; "
            "connect-src * data: blob:; "
            "worker-src 'self' blob:; "
            "frame-src 'self' blob:; "
            "object-src 'self' blob:"
        )
        self.assertTrue(
            compat.validate_stock_csp(
                csp, allow_inline_script_hash=True, entry_body=html
            )
        )
        # Mismatched inline script must fail closed.
        tampered = html.replace(b"__oc = 1", b"__oc = 2")
        self.assertFalse(
            compat.validate_stock_csp(
                csp, allow_inline_script_hash=True, entry_body=tampered
            )
        )
        # Unsafe script-src must fail closed.
        unsafe = csp.replace(f"'sha256-{h}'", "'unsafe-inline'")
        self.assertFalse(
            compat.validate_stock_csp(
                unsafe, allow_inline_script_hash=True, entry_body=html
            )
        )

    def test_dynamic_stock_reply_and_asset_spec_across_2x(self):
        for version in ("2.2.6", "2.4.1", "2.5.0"):
            spec = ingress._stock_asset_spec(
                b"/_assets/index-NewHash250.js", None, version=version
            )
            self.assertEqual(spec, (compat.MAX_DYNAMIC_ASSET_BYTES, None))
            self.assertIsNone(
                ingress._stock_asset_spec(
                    b"/_assets/../etc/passwd.js", None, version=version
                )
            )
            self.assertIsNone(
                ingress._stock_asset_spec(b"/sw.js", None, version=version)
            )

    def test_session_inbox_columns_allow_250_wake_on_restart_and_refuse_unknown(self):
        base = {
            "id": ("TEXT", False, True),
            "session_id": ("TEXT", True, False),
            "type": ("TEXT", True, False),
            "payload": ("TEXT", True, False),
            "delivery": ("TEXT", True, False),
            "enqueued_seq": ("INTEGER", True, False),
            "time_created": ("INTEGER", True, False),
        }
        self.assertTrue(compat.valid_session_inbox_columns(base))
        v250 = {**base, "wake_on_restart": ("INTEGER", True, False)}
        self.assertTrue(compat.valid_session_inbox_columns(v250))
        unknown = {**v250, "surprise_col": ("TEXT", False, False)}
        self.assertFalse(compat.valid_session_inbox_columns(unknown))

    def test_compat_warnings_are_fixed_and_actionable(self):
        for cat in compat.COMPAT_WARNINGS:
            msg = compat.compat_warning(cat, "2.6.0")
            self.assertIn("OpenCode 2.6.0", msg)
            self.assertIn("oc-box start", msg)


if __name__ == "__main__":
    unittest.main()
