"""Pinned composer wire against synthetic HTTP and real counted OGD v3."""

import base64
from contextlib import ExitStack
import json
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import quote_plus

from oc_box import web_manager_stock_composer as composer
from oc_box.web_guest_worker_drain import DrainReview
import test_web_manager_native_pair as fixture


class ComposerTests(fixture.GuestOwnerFixture, unittest.TestCase):
    pair = fixture.OriginalPairTransportTests.pair
    exchange = fixture.OriginalPairTransportTests.exchange
    read_reply = fixture.OriginalPairTransportTests.read_reply
    send = fixture.OriginalPairTransportTests.send
    postpair = fixture.OriginalPairTransportTests.postpair
    mount_challenge = fixture.OriginalPairTransportTests.mount_challenge
    mount_confirm = fixture.OriginalPairTransportTests.mount_confirm

    def test_scoped_catalogs_and_verified_selection_batch(self):
        session = "ses_composer_fixture"
        detail = f"/api/session/{session}"
        old_model = {"id": "standard", "providerID": "fixture"}
        new_model = {"id": "standard", "providerID": "fixture", "variant": "high"}
        ack = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"

        with ExitStack() as stack:
            page = fixture._ENTRY.ljust(9401, b" ")
            entry = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                b"Content-Length: 9401\r\nConnection: close\r\nCache-Control: no-cache\r\n"
                b"X-Content-Type-Options: nosniff\r\nContent-Security-Policy: "
                + fixture._ENTRY_CSP.encode("ascii")
                + b"\r\n\r\n"
                + page
            )
            state, _, pair, _ = self.postpair(
                stack,
                before_mount=True,
                stock_mount=True,
                stock_events=True,
                stock_session=session,
                stock_send=True,
                stock_composer=True,
            )
            backend = self.postpair_backend
            backend.concurrent_events = True
            cookie = (
                fixture.native._cookie_name(pair.native.authority)
                + "="
                + fixture._COOKIE
            )
            header = b"Cookie: " + cookie.encode("ascii")
            server_key = base64.urlsafe_b64encode(pair.native.origin.encode()).rstrip(
                b"="
            )
            mount = b"/server/" + server_key + b"/session/" + session.encode("ascii")
            loc = {"directory": backend.directory}
            paths = {
                kind: f"/api/{kind}?location%5Bdirectory%5D="
                + quote_plus(backend.directory)
                for kind in ("provider", "model", "agent")
            }
            root = {
                "id": session,
                "projectID": "global",
                "location": loc,
                "agent": "build",
                "model": old_model,
                "time": {"created": 1, "updated": 2},
            }
            private = "synthetic-private-options"
            model = {
                "id": "standard",
                "modelID": "standard-upstream",
                "providerID": "fixture",
                "name": "Standard",
                "type": "chat",
                "enabled": True,
                "status": "active",
                "headers": {"Authorization": private},
                "settings": {"tls": {"key": private}},
                "capabilities": {"input": ["text"], "output": ["text"], "tools": True},
                "variants": [{"id": "high", "settings": {"apiKey": private}}],
                "cost": [{"input": 1, "output": 2, "cache": {"read": 0, "write": 0}}],
                "time": {"released": 0},
                "limit": {"context": 4096, "output": 2048},
            }
            agent = {
                "id": "plan",
                "name": "Plan",
                "mode": "primary",
                "hidden": False,
                "system": private,
                "request": {
                    "settings": {"private": private},
                    "headers": {},
                    "body": {},
                },
                "permissions": [
                    {"resource": private, "action": "read", "effect": "ask"}
                ],
            }
            data = {
                "provider": [
                    {
                        "id": "fixture",
                        "name": "Fixture",
                        "package": "@fixture/provider",
                        "activation": "enabled",
                        "settings": {"apiKey": private},
                    },
                ],
                "model": [model, {**model, "id": "disabled", "enabled": False}],
                "agent": [agent, {**agent, "id": "hidden", "hidden": True}],
            }

            def give(path, response):
                backend.session_replies[f"GET {path} HTTP/1.1"] = (
                    "application/json",
                    fixture.json_reply(response),
                )

            def read(path, *, site=pair.native, supplied=header, extra=()):
                return self.read_reply(
                    site,
                    fixture.wire(
                        site, b"GET", path.encode("ascii"), headers=(supplied, *extra)
                    ),
                )

            def post(path, value, *, origin=True):
                body = json.dumps(value, separators=(",", ":")).encode()
                return self.read_reply(
                    pair.native,
                    fixture.wire(
                        pair.native,
                        b"POST",
                        path.encode("ascii"),
                        origin=pair.native.origin if origin else None,
                        headers=(
                            header,
                            b"Content-Type: application/json",
                            f"Content-Length: {len(body)}".encode(),
                        ),
                    )
                    + body,
                )

            used = []

            def mutation(start, headers, body):
                if (
                    headers.get("Authorization") is not None
                    or headers.get("Origin") != pair.native.origin
                    or headers.get("Host") != pair.native.authority
                    or headers.get("Cookie") != cookie
                ):
                    raise ValueError("Unexpected synthetic setter authority.")
                used.append((start, body))
                if len(used) < 3:  # Third 204 lacks a matching native readback.
                    root.update(json.loads(body))
                    give(detail, {"data": root})
                return ack

            backend.session_replies[f"GET {mount.decode('ascii')} HTTP/1.1"] = (
                "text/html",
                entry,
            )
            give(detail, {"data": root})
            for kind in paths:
                give(paths[kind], {"location": loc, "data": data[kind]})
            for kind in ("agent", "model"):
                backend.choice_handlers[f"POST {detail}/{kind} HTTP/1.1"] = mutation

            nonce = self.mount_challenge(pair, cookie)
            self.assertEqual(self.mount_confirm(pair, cookie, nonce, path=mount), entry)
            self.assertEqual(read(paths["model"]), b"")
            with socket.create_connection(pair.native.address, timeout=5) as peer:
                peer.sendall(
                    fixture.wire(pair.native, b"GET", b"/api/event", headers=(header,))
                )
                with peer.makefile("rb") as event:
                    self.assertEqual(
                        event.read(len(fixture._EVENT_REPLY)), fixture._EVENT_REPLY
                    )
                    initial = len(backend.requests)
                    self.assertEqual(read(paths["provider"], site=pair.manager), b"")
                    self.assertEqual(
                        read(paths["agent"], supplied=header[:-1] + b"Y"), b""
                    )
                    self.assertEqual(read(paths["model"] + "&types=chat"), b"")
                    self.assertEqual(read("/api/provider"), b"")
                    self.assertEqual(
                        read(paths["agent"], extra=(b"X-OpenCode-Directory: /other",)),
                        b"",
                    )
                    self.assertEqual(
                        post(detail + "/agent", {"agent": "plan"}, origin=False), b""
                    )
                    self.assertEqual(
                        post("/api/session/ses_other/model", {"model": new_model}), b""
                    )
                    self.assertEqual(
                        post(
                            detail + "/model", {"model": {**new_model, "headers": {}}}
                        ),
                        b"",
                    )
                    self.assertEqual(len(backend.requests), initial)

                    for kind in paths:
                        raw = read(paths[kind])
                        self.assertTrue(raw.startswith(b"HTTP/1.1 200 OK\r\n"))
                        self.assertNotIn(private.encode(), raw)
                        output = json.loads(raw.partition(b"\r\n\r\n")[2])
                        self.assertEqual(output["location"], loc)
                        self.assertEqual(len(output["data"]), 1)
                        row = output["data"][0]
                        if kind == "model":
                            self.assertEqual(row["variants"], [{"id": "high"}])
                            self.assertEqual(row["capabilities"], model["capabilities"])
                        elif kind == "agent":
                            self.assertEqual(
                                (
                                    row["id"],
                                    row["permissions"],
                                    row["request"]["settings"],
                                ),
                                ("plan", [], {}),
                            )
                        else:
                            self.assertEqual(row["id"], "fixture")
                            self.assertNotIn("settings", row)
                        self.assertEqual(
                            backend.requests[-1][0], f"GET {paths[kind]} HTTP/1.1"
                        )

                    give(
                        paths["provider"],
                        {"location": {"directory": "/other"}, "data": data["provider"]},
                    )
                    self.assertEqual(read(paths["provider"]), b"")
                    give(paths["provider"], {"location": loc, "data": data["provider"]})
                    count = len(backend.requests)
                    self.assertEqual(
                        read(paths["provider"]), b""
                    )  # Failed read spent its use.
                    self.assertEqual(len(backend.requests), count)
                    self.assertEqual(
                        post(detail + "/agent", {"agent": "hidden"}), composer.REFUSED
                    )
                    self.assertEqual(
                        post(
                            detail + "/model",
                            {"model": {**new_model, "variant": "other"}},
                        ),
                        composer.REFUSED,
                    )
                    self.assertEqual(used, [])
                    # Restricted Studio has no setters: the app's model request
                    # before Send is answered here only when it changes nothing.
                    reviewed = SimpleNamespace(
                        proof=SimpleNamespace(
                            profile=state._selected_session,
                            project=state._session_project,
                            cookie=cookie,
                        )
                    )
                    bare = {key: value for key, value in root.items() if key != "model"}
                    with (
                        patch.object(state, "_send_only_chat", True),
                        patch.object(state, "_chat_requires_read_grant", True),
                        patch.object(state, "_chat", reviewed),
                        patch.object(state, "_chat_reads_current", lambda: True),
                    ):
                        for stored, unchanged in (
                            (old_model, True),
                            ({**old_model, "variant": "default"}, True),
                            ({**old_model, "variant": "high"}, False),
                            ({**old_model, "id": "previous"}, False),
                            (None, False),
                        ):
                            with self.subTest(stored=stored):
                                row = {**bare, "model": stored} if stored else bare
                                give(detail, {"data": row})
                                raw = post(detail + "/model", {"model": old_model})
                                if unchanged:
                                    self.assertTrue(
                                        raw.startswith(b"HTTP/1.1 204 No Content\r\n")
                                    )
                                else:
                                    self.assertEqual(raw, composer.REFUSED)
                                self.assertEqual(used, [])
                                self.assertFalse(state._composer_gate.uncertain)
                    give(detail, {"data": root})
                    self.assertEqual(post(detail + "/agent", {"agent": "plan"}), ack)
                    self.assertEqual(post(detail + "/model", {"model": new_model}), ack)
                    # Choices past the write budget are refused without a request.
                    writes = state._composer_gate.writes
                    state._composer_gate.writes = composer.CHOICE_USES
                    count = len(backend.requests)
                    self.assertEqual(
                        post(detail + "/agent", {"agent": "plan"}), composer.REFUSED
                    )
                    self.assertEqual(len(backend.requests), count)
                    state._composer_gate.writes = writes
                    self.assertEqual(
                        post(detail + "/model", {"model": old_model}),
                        composer.UNCONFIRMED,
                    )
                    count = len(backend.requests)
                    self.assertEqual(
                        post(detail + "/model", {"model": old_model}),
                        composer.UNCONFIRMED,
                    )
                    self.assertEqual(
                        post(detail + "/agent", {"agent": "plan"}), composer.UNCONFIRMED
                    )
                    prompt = {
                        "id": "msg_019abc000001Abcdef12345678",
                        "text": "synthetic",
                        "files": [],
                        "agents": [],
                        "skills": [],
                        "delivery": "steer",
                        "metadata": {
                            "displayText": "synthetic",
                            "comments": [],
                            "attachments": [],
                            "agent": "plan",
                            "model": {
                                "modelID": "standard",
                                "providerID": "fixture",
                                "variant": "high",
                            },
                        },
                    }
                    self.assertEqual(
                        post(detail + "/prompt", prompt), composer.SEND_BLOCKED
                    )
                    self.assertEqual(len(backend.requests), count)
                    self.assertEqual(
                        [(start, json.loads(body)) for start, body in used],
                        [
                            (f"POST {detail}/agent HTTP/1.1", {"agent": "plan"}),
                            (f"POST {detail}/model HTTP/1.1", {"model": new_model}),
                            (f"POST {detail}/model HTTP/1.1", {"model": old_model}),
                        ],
                    )
            self.assertTrue(backend.event_closed.wait(3))
            self.assertIsNone(backend.error)
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_config_catalog_projects_only_model_selection_and_rejects_mutation(self):
        from oc_box import web_manager_stock_session as session_view

        profile = session_view.selected_session(
            "http://native.0123456789abcdef0123456789abcdef.localhost:41001",
            "ses_config_fixture",
            "/project",
        )
        path = composer.target(profile, "config")
        self.assertEqual(
            composer.match(b"GET " + path + b" HTTP/1.1", profile),
            (path, "config", False),
        )
        self.assertIsNone(
            composer.match(b"POST " + profile.detail + b"/config HTTP/1.1", profile)
        )
        raw_body = json.dumps(
            [
                {"type": "directory", "path": "/private/host/config"},
                {
                    "type": "document",
                    "path": "/private/host/opencode.json",
                    "info": {
                        "model": "fixture/gpt-studio-browser-fixture",
                        "provider": {"fixture": {"apiKey": "secret-token"}},
                    },
                },
                {
                    "type": "document",
                    "path": "/private/other.json",
                    "info": {
                        "model": {
                            "providerID": "fixture",
                            "model": "gpt-studio-browser-fixture",
                            "variant": "default",
                        },
                        "mcp": {"srv": {"env": {"SECRET": "nope"}}},
                    },
                },
            ]
        ).encode("utf-8")
        raw = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(raw_body)}\r\nConnection: close\r\n\r\n".encode()
            + raw_body
        )
        projected = composer.catalog(raw, profile, "config")
        self.assertEqual(
            projected,
            [
                {
                    "type": "document",
                    "info": {"model": "fixture/gpt-studio-browser-fixture"},
                },
                {
                    "type": "document",
                    "info": {
                        "model": {
                            "providerID": "fixture",
                            "model": "gpt-studio-browser-fixture",
                            "variant": "default",
                        }
                    },
                },
            ],
        )
        reply = composer.catalog_reply(projected)
        for leaked in (b"/private/host", b"secret-token", b"SECRET", b"nope"):
            self.assertNotIn(leaked, reply)
