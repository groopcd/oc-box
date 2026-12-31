"""Restricted Studio serves nothing of the native web app.

Each case binds the real Studio server with exactly the arguments the launcher
passes in that mode, links a browser over its real sockets and then asks for
every native page, asset and API route with the issued native cookie.
"""

import base64
from contextlib import ExitStack, nullcontext
import hmac
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import quote_plus

from oc_box import oc_box as box
from oc_box import web_guest_duplex_exec as duplex
from oc_box import web_guest_duplex_worker as duplex_worker
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_native_pair as pairing
from oc_box import web_manager_possession as possession
from oc_box import web_manager_reservations as ports
from oc_box import web_native_pair as native
from oc_box import web_studio_attach as attach
from oc_box import workspace_control
import test_web_manager_native_pair as fixture
from test_web_manager_ingress import wire
from test_web_manager_possession import form
from guest_owner_fixture import _PID


_SESSION = "ses_restricted_root"
_OPENING = b"o" * 32
_KEY = b"k" * 32


class _Stop(Exception):
    pass


def _launch_arguments(*, session, **mode):
    """The exact keyword arguments the launcher gives the Studio server."""
    seen = {}

    class Owner:
        def __init__(self, *args, **kwargs):
            self.data = {"id": "w1"}

        def resolve_session(self, requested):
            return session

        def close(self):
            pass

    class Transport:
        def __init__(self, *args):
            pass

        def bind(self, **kwargs):
            seen.update(kwargs)
            raise _Stop

    with (
        patch.object(attach, "AttachedStudioOwner", Owner),
        patch.object(attach.pairing, "OriginalPairTransport", Transport),
        patch.object(
            attach.studio_init_offer, "terminal", return_value=nullcontext(None)
        ),
    ):
        try:
            attach.run_live_studio(
                SimpleNamespace(),
                Path("/fixture"),
                {"id": "w1"},
                {},
                no_open=True,
                **mode,
            )
        except _Stop:
            pass
    return seen


class RestrictedStudioRouteTests(unittest.TestCase):
    exchange = fixture.OriginalPairTransportTests.read_reply

    def serve(self, stack, session, *, bind=None, **mode):
        arguments = _launch_arguments(session=session, **mode)
        root = Path(stack.enter_context(TemporaryDirectory()))
        stack.enter_context(
            patch.dict(
                os.environ,
                {"OC_BOX_STATE_HOME": str(root / "state"), "OC_BOX_CONTAINER": ""},
            )
        )
        project = root / "project"
        project.mkdir()
        path, data = box.create_workspace(project, "tumbleweed")
        data.update(ready=True, opencode_version="2.4.1")
        box.atomic_json(path, data)
        workspace_control.capture(path)
        backend = fixture.FixtureBackend(
            stack, directory=box.container_project(data), selected=session
        )
        if session is not None:
            row = {
                "id": session,
                "projectID": "global",
                "location": {"directory": backend.directory},
                "time": {"created": 1, "updated": 2},
            }
            backend.session_replies[f"GET /api/session/{session} HTTP/1.1"] = (
                "application/json",
                fixture.json_reply({"data": row}),
            )

        def relay_command(binding):
            source = Path(duplex_worker.__file__).read_text(encoding="utf-8")
            return box.ContainerCommand(
                [sys.executable, "-I", "-S", "-B", "-c", source, str(backend.port)],
                {"PATH": "/usr/bin:/bin"},
            )

        stack.enter_context(
            patch.object(
                attach.web_named_protocol,
                "_running_instance",
                return_value=("a" * 64, "2026-12-13T00:00:00Z"),
            )
        )
        stack.enter_context(
            patch.object(attach, "_probe_live_info", return_value=(_PID, "2.4.1"))
        )
        stack.enter_context(patch.object(duplex, "_command", side_effect=relay_command))

        def chat(transport, attempt, **_):
            return {"status": "queued"} if attempt.text else {"messages": []}

        stack.enter_context(
            patch.object(pairing.OriginalPairTransport, "_run_chat", chat)
        )
        owner = attach.AttachedStudioOwner(
            box,
            path,
            data,
            {
                "url": backend.endpoint,
                "password": fixture._PASSWORD,
                "workspace": data["id"],
                "version": "2.4.1",
            },
            engine_env={"PATH": "/usr/bin:/bin"},
        )
        stack.callback(owner.close)
        allocation = ports.DualReservations()
        stack.callback(allocation.close)
        pair = allocation.take()
        state = pairing.OriginalPairTransport(owner, allocation, pair).bind(
            **{**arguments, **(bind or {})}
        )
        stack.callback(state.coordinator.drain_review)
        stack.callback(state.close)
        invite = state.take_invitation()
        self.assertTrue(state.coordinator.start())
        return backend, pair, state, invite

    def get(self, site, path, *, cookie=None):
        headers = () if cookie is None else (b"Cookie: " + cookie.encode("ascii"),)
        return self.exchange(site, wire(site, b"GET", path, headers=headers))

    def post(self, site, path, *fields, cookie=None):
        headers = () if cookie is None else (b"Cookie: " + cookie.encode("ascii"),)
        return self.exchange(
            site,
            wire(
                site,
                b"POST",
                path,
                origin=site.origin,
                body=form(*fields),
                headers=headers,
            ),
        )

    def send_body(self, site, path, content_type, body, *, cookie=None):
        fields = [
            b"POST " + path + b" HTTP/1.1",
            b"Host: " + site.authority.encode("ascii"),
            b"Origin: " + site.origin.encode("ascii"),
            b"Content-Type: " + content_type,
            b"Content-Length: " + str(len(body)).encode("ascii"),
        ]
        if cookie is not None:
            fields.append(b"Cookie: " + cookie.encode("ascii"))
        return self.exchange(site, b"\r\n".join((*fields, b"", b"")) + body)

    def body(self, reply):
        head, _, body = reply.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 200 OK\r\n"), reply)
        return body

    def word(self, reply):
        return base64.urlsafe_b64decode(self.body(reply) + b"=")

    def link(self, pair, invite):
        """The browser handshake that both Chat and the panels rest on."""
        self.body(self.get(pair.manager, b"/studio"))
        slot = self.word(
            self.post(pair.manager, b"/studio", (b"invite", invite), (b"key", _KEY))
        )
        self.body(self.get(pair.native, ingress.NATIVE_PATH))
        self.body(self.get(pair.native, ingress.page.FRAME_PATH))
        commitment = possession._frame_commitment(slot, _OPENING)
        binding = self.word(
            self.post(
                pair.manager,
                b"/studio",
                (b"slot", slot),
                (b"commitment", commitment),
                (b"proof", possession._proof(_KEY, b"pin", slot, commitment)),
            )
        )
        redeemed = self.post(
            pair.native,
            ingress.NATIVE_PATH,
            (b"binding", binding),
            (b"opening", _OPENING),
        )
        self.assertTrue(redeemed.startswith(b"HTTP/1.1 302 Found\r\n"), redeemed)
        cookie = native._cookie_name(pair.native.authority) + "=" + fixture._COOKIE
        nonce = self.word(
            self.post(
                pair.native,
                ingress.MOUNT_CHALLENGE_PATH,
                (b"slot", slot),
                cookie=cookie,
            )
        )
        proof = hmac.digest(
            _OPENING,
            b"oc-box/studio-manager/before-mount/v1\0" + slot + nonce,
            "sha256",
        )
        return slot, cookie, ((b"challenge", nonce), (b"proof", proof))

    def prove_and_approve(self, pair, state, slot, cookie, mount_proof):
        confirmed = self.post(
            pair.native, ingress.MOUNT_CONFIRM_PATH, *mount_proof, cookie=cookie
        )
        self.assertTrue(confirmed.startswith(b"HTTP/1.1 204 "), confirmed)
        challenge = self.word(
            self.post(pair.manager, ingress.DOCUMENT_PATH, (b"slot", slot))
        )
        key = hmac.digest(
            _KEY, b"oc-box/studio-manager/document-key/v1\0" + slot, "sha256"
        )
        proved = self.post(
            pair.manager,
            ingress.DOCUMENT_PATH,
            (b"challenge", challenge),
            (
                b"proof",
                hmac.digest(
                    key,
                    b"oc-box/studio-manager/document-proof/v1\0" + challenge,
                    "sha256",
                ),
            ),
        )
        self.assertTrue(proved.startswith(b"HTTP/1.1 204 "), proved)
        grant = state.approve_manager_reads(
            attach._LIVE_CAPABILITIES,
            confirm_local=lambda review, **_: review,
            grant_seconds=attach.LIVE_GRANT_SECONDS,
        )
        self.assertIsNotNone(grant)
        read_key = hmac.digest(
            _KEY, b"oc-box/studio-manager/read-key/v1\0" + slot, "sha256"
        )
        nonce = self.word(
            self.post(pair.manager, ingress.READ_CHALLENGE_PREFIX + b"approval")
        )
        self.body(
            self.post(
                pair.manager,
                ingress.READ_PROOF_PREFIX + b"approval",
                (b"challenge", nonce),
                (
                    b"proof",
                    hmac.digest(
                        read_key,
                        b"oc-box/studio-manager/read-proof/v1\0approval\0" + nonce,
                        "sha256",
                    ),
                ),
            )
        )

    def chat(self, pair, slot, ordinal, kind, text=b""):
        key = hmac.digest(_KEY, b"oc-box/studio-manager/chat-key/v1\0" + slot, "sha256")
        prefix = ordinal.to_bytes(4, "big") + bytes([kind])
        tag = hmac.digest(
            key, b"oc-box/studio-manager/chat-action/v1\0" + prefix + text, "sha256"
        )
        reply = self.send_body(
            pair.manager,
            ingress.CHAT_PATH,
            b"application/octet-stream",
            prefix + tag + text,
        )
        return json.loads(self.body(reply)) if reply else None

    def assert_refused(self, backend, pair, cookie, session, mount_proof):
        """Every route that only an embedded native app would ask for."""
        location = "?location%5Bdirectory%5D=" + quote_plus(backend.directory)
        server = base64.urlsafe_b64encode(pair.native.origin.encode()).rstrip(b"=")
        selected = session or _SESSION
        root = f"/api/session/{selected}"
        reads = [
            "/",
            "/oc-box/studio/original-frame",
            "/oc-box/studio/original-bootstrap.mjs",
            "/api/info",
            "/api/event",
            "/api/location",
            "/api/project",
            "/assets/index-0123abcd.js",
            "/assets/index-0123abcd.css",
            "/favicon-v3.svg",
            "/api/session/active",
            "/api/location" + location,
            "/api/vcs" + location,
            "/api/agent" + location,
            "/api/model" + location,
            "/api/provider" + location,
            "/api/config" + location,
            root,
            root + "/message?limit=40&order=desc",
            root + "/inbox",
            f"/api/session?limit=200&order=desc&parentID={selected}",
        ]
        # The two mounts carry a genuine form proof, the API writes JSON.
        mounts = ["/", f"/server/{server.decode()}/session/{selected}"]
        model = {"model": {"id": "model", "providerID": "provider"}}
        writes = [
            (root + "/prompt", {"id": "msg_019abc000001Abcdef12345678", "text": "x"}),
            (root + "/model", model),
            (root + "/agent", {"agent": "build"}),
        ]
        before = len(backend.requests)
        for path in reads:
            with self.subTest(method="GET", path=path):
                self.assertEqual(
                    self.get(pair.native, path.encode("ascii"), cookie=cookie), b""
                )
        for path in mounts:
            with self.subTest(method="POST", path=path):
                self.assertEqual(
                    self.post(
                        pair.native,
                        path.encode("ascii"),
                        *mount_proof,
                        cookie=cookie,
                    ),
                    b"",
                )
        for path, value in writes:
            with self.subTest(method="POST", path=path):
                self.assertEqual(
                    self.send_body(
                        pair.native,
                        path.encode("ascii"),
                        b"application/json",
                        json.dumps(value).encode("ascii"),
                        cookie=cookie,
                    ),
                    b"",
                )
        with self.subTest(route="nothing reached native OpenCode"):
            self.assertEqual(
                [line for line, _ in backend.requests[before:]],
                [],
            )

    def test_restricted_modes_serve_no_native_app_and_keep_chat(self):
        for mode, send in (("read_only", False), ("send_only", True)):
            with self.subTest(mode=mode), ExitStack() as stack:
                backend, pair, state, invite = self.serve(
                    stack, _SESSION, **{mode: True}
                )
                slot, cookie, mount_proof = self.link(pair, invite)
                self.assert_refused(backend, pair, cookie, _SESSION, mount_proof)
                self.prove_and_approve(pair, state, slot, cookie, mount_proof)
                self.assert_refused(backend, pair, cookie, _SESSION, mount_proof)
                self.assertEqual(self.chat(pair, slot, 1, 1), {"messages": []})
                self.assertIsNone(self.chat(pair, slot, 2, 3))  # "Is it mounted?"
                self.assertEqual(
                    self.chat(pair, slot, 3, 2, b"hello"),
                    {"status": "queued"} if send else None,
                )

    def test_restricted_chat_cannot_be_bound_with_the_native_app_mounted(self):
        for mode in ("read_only", "send_only"):
            with self.subTest(mode=mode), ExitStack() as stack:
                with self.assertRaises(
                    (ingress.IngressError, native.NativePairError)
                ):
                    self.serve(
                        stack, _SESSION, bind={"stock_mount": True}, **{mode: True}
                    )

    def test_restricted_modes_without_a_conversation_serve_no_native_home(self):
        for mode in ("read_only", "send_only"):
            with self.subTest(mode=mode), ExitStack() as stack:
                backend, pair, state, invite = self.serve(stack, None, **{mode: True})
                slot, cookie, mount_proof = self.link(pair, invite)
                self.assert_refused(backend, pair, cookie, None, mount_proof)
                self.prove_and_approve(pair, state, slot, cookie, mount_proof)
                self.assert_refused(backend, pair, cookie, None, mount_proof)


if __name__ == "__main__":
    unittest.main()
