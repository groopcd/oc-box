"""Original owner and OGD v3 over synthetic TCP and real local worker pipes."""

import base64
from contextlib import ExitStack, contextmanager
from contextvars import Context
from dataclasses import dataclass, replace
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from threading import Event, Lock, Thread
from types import SimpleNamespace
import unittest
from time import monotonic
from unittest.mock import Mock, patch
from urllib.parse import quote_plus

from oc_box import web_guest_duplex_exec as duplex
from oc_box import web_manager_access as access
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_join as join
from oc_box import web_manager_native_events as native_events
from oc_box import web_manager_native_pair as pair_transport
from oc_box import web_manager_operations as operations
from oc_box import web_manager_possession as possession
from oc_box import web_manager_reads as reads
from oc_box import web_manager_reservations as ports
from oc_box import web_manager_stock_composer as composer
from oc_box import web_manager_stock_send as stock_send
from oc_box import web_manager_stock_session as stock_session
from oc_box import web_native_pair as native
from oc_box import workspace_control
from oc_box import workspace_preferences as preferences
from oc_box.web_guest_worker_drain import DrainReview
from test_web_manager_ingress import wire
from test_web_manager_possession import form
from guest_owner_fixture import GuestOwnerFixture, _PID


_CODE = "Z" * 22
_PASSWORD = "a" * 42 + "A"  # Synthetic guest readiness record.
_BASIC = "Basic " + base64.b64encode(("opencode:" + _PASSWORD).encode()).decode()
_COOKIE = "r" * 10 + "." + "s" * 43
_ENTRY = b'<!doctype html><html><script type="module" src="/fixture-module.js"></script></html>'


def _entry_reply(body):
    return (
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
        "Cache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\n"
        f"Content-Security-Policy: {pair_transport._ENTRY_CSP}\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    ).encode("ascii") + body


_ENTRY_REPLY = _entry_reply(_ENTRY)
_CONNECTED = b'data: {"id":"evt_synthetic","type":"server.connected","data":{}}\n\n'
_EVENT_REPLY = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
    b"Transfer-Encoding: chunked\r\nCache-Control: no-cache, no-transform\r\n"
    b"X-Accel-Buffering: no\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
    + b"".join(
        f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n"
        for part in (_CONNECTED[:17], _CONNECTED[17:])
    )
)


# The send review lane has no producer since the resident path was removed; these
# stand-ins keep its remaining checks covered.
@dataclass(frozen=True)
class NativeSendReview:
    root: str
    provider_id: str
    model_id: str


class NativeCacheHeaderTests(unittest.TestCase):
    def test_native_json_admits_only_the_reviewed_cache_headers(self):
        site = SimpleNamespace(origin="http://127.0.0.1:39141")
        body = b'{"data":[]}'
        envelope = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n".encode("ascii")
        )
        exposed = b"Access-Control-Expose-Headers: etag,vary\r\n"
        vary = b"Vary: Accept-Encoding, Authorization, X-OpenCode-Directory, Origin\r\n"
        digest = base64.urlsafe_b64encode(sha256(body).digest()).rstrip(b"=")
        cache = vary + b'Cache-Control: no-cache\r\nETag: W/"' + digest + b'"\r\n'
        detail = b"/api/session/ses_synthetic"
        catalog = b"/api/model?location%5Bdirectory%5D=%2Fwork"
        cases = (
            ("legacy detail", detail, b"", True),
            ("native detail", detail, exposed, True),
            ("native catalog", catalog, exposed + cache, True),
            ("ETag outside catalog", detail, exposed + cache, False),
            (
                "ETag from a different body",
                catalog,
                exposed + cache.replace(digest, b"A" * 43),
                False,
            ),
            (
                "incomplete cache scope",
                catalog,
                exposed + cache.replace(vary, b"Vary: Origin\r\n"),
                False,
            ),
            (
                "public cache",
                catalog,
                exposed + cache.replace(b"no-cache", b"public"),
                False,
            ),
            (
                "unexpected exposure",
                detail,
                b"Access-Control-Expose-Headers: *\r\n",
                False,
            ),
            ("duplicate exposure", detail, exposed * 2, False),
        )
        for label, path, headers, accepted in cases:
            with self.subTest(case=label):
                raw = envelope + headers + b"\r\n" + body
                if accepted:
                    self.assertFalse(
                        pair_transport._checked_stock_reply(
                            raw,
                            site,
                            html=False,
                            request_path=path,
                        )
                    )
                else:
                    with self.assertRaises(native.NativePairError):
                        pair_transport._checked_stock_reply(
                            raw,
                            site,
                            html=False,
                            request_path=path,
                        )

    def test_native_html_requires_the_entry_policy_chunked_or_not(self):
        site = SimpleNamespace(origin="http://127.0.0.1:39141")
        self.assertTrue(
            pair_transport._checked_stock_reply(_ENTRY_REPLY, site, html=True)
        )
        policy = f"Content-Security-Policy: {pair_transport._ENTRY_CSP}\r\n".encode()
        bare = _ENTRY_REPLY.replace(policy, b"")
        head, _, body = bare.partition(b"\r\n\r\n")
        chunked = (
            head.replace(
                f"Content-Length: {len(body)}".encode(), b"Transfer-Encoding: chunked"
            )
            + f"\r\n\r\n{len(body):x}\r\n".encode()
            + body
            + b"\r\n0\r\n\r\n"
        )
        plain = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        for label, raw in (
            ("unchunked", bare),
            ("chunked", chunked),
            ("no hardening headers", plain),
            (
                "weak policy",
                _ENTRY_REPLY.replace(policy, b"Content-Security-Policy: x\r\n"),
            ),
        ):
            with self.subTest(case=label), self.assertRaises(native.NativePairError):
                pair_transport._checked_stock_reply(raw, site, html=True)

        origin = "http://127.0.0.1:39141"
        head = _EVENT_REPLY.partition(b"\r\n\r\n")[0]
        current = head + (
            b"\r\nVary: Accept-Encoding, Origin"
            b"\r\nAccess-Control-Expose-Headers: etag,vary"
        )
        native_events._check_head(head, origin)
        native_events._check_head(current, origin)
        for name, response in (
            ("compressed", current + b"\r\nContent-Encoding: gzip"),
            ("unexpected exposure", current.replace(b"etag,vary", b"*")),
            ("unexpected vary", current.replace(b"Accept-Encoding, Origin", b"*")),
        ):
            with self.subTest(case=name), self.assertRaises(native.NativePairError):
                native_events._check_head(response, origin)


class ReviewedNativeTurnStatusTests(unittest.TestCase):
    def test_reserved_turn_clears_previous_status_even_if_it_never_dispatches(self):
        transport = object.__new__(pair_transport.OriginalPairTransport)
        transport._native_send_review = object()
        transport._native_turn = None
        transport._native_turn_verified = True
        proof = SimpleNamespace(profile=object(), project="project")
        transport._selected, transport._selected_project = proof.profile, proof.project
        use = object()
        scope = transport._resident_lease = SimpleNamespace(
            owner=SimpleNamespace(native_send_review=transport._native_send_review)
        )
        attempt = possession._ChatAttempt(
            SimpleNamespace(proof=proof), object(), "Synthetic prompt"
        )
        transport._state = SimpleNamespace(
            _lock=Lock(),
            _chat_send_blocked=False,
            _send_gate=stock_send.Gate(),
            _live=lambda: True,
            _chat_reads_current=lambda: True,
            _chat=attempt.admission,
            _chat_active=attempt,
        )
        workers = Mock()
        workers.on_retirement.side_effect = [False, True]

        def status():
            return transport._native_turn_status(scope, attempt, monotonic() + 1, None)

        with self.assertRaises(native.NativePairError):
            transport._begin_native_turn(scope, attempt, workers, use)
        self.assertEqual(status(), "verified")

        transport._begin_native_turn(scope, attempt, workers, use)
        self.assertEqual(status(), "pending")
        retired_use, retire = workers.on_retirement.call_args.args
        self.assertIs(retired_use, use)
        self.assertTrue(retire(True))
        self.assertEqual(status(), "none")

    def test_chat_borrows_one_json_peer_and_publishes_only_after_exact_retirement(self):
        cases = {
            "confirmed": "verified",
            "relay-not-retired": None,
            "count-not-retired": None,
            "read-grant-revoked": "unconfirmed",
            "native-review-lost": "unconfirmed",
            "different-ack": "unconfirmed",
            "incomplete-turn": "pending",
            "ambiguous-proof": "unconfirmed",
        }
        for case, expected in cases.items():
            with self.subTest(case=case):
                transport = object.__new__(pair_transport.OriginalPairTransport)
                review = transport._native_send_review = object()
                transport._native_turn_verified = False
                owner = transport._owner = SimpleNamespace(native_send_review=review)
                scope = transport._resident_lease = SimpleNamespace(
                    owner=owner,
                    identity=SimpleNamespace(endpoint="http://127.0.0.1:49876"),
                )
                profile = SimpleNamespace(
                    session="ses_reviewed",
                    directory="/work/project",
                    detail=b"/api/session/ses_reviewed",
                )
                proof = SimpleNamespace(
                    profile=profile, project="project", cookie=_COOKIE
                )
                attempt = possession._ChatAttempt(
                    SimpleNamespace(proof=proof), object(), None
                )
                transport._selected, transport._selected_project = (
                    profile,
                    proof.project,
                )
                turn = transport._native_turn = pair_transport._NativeTurn(
                    scope,
                    profile,
                    proof.project,
                    review,
                    b"digest",
                    "queue",
                    ident="msg_ack",
                    dispatched=True,
                    retired=True,
                )
                manager, use, activity = object(), object(), object()
                native_site = SimpleNamespace(
                    origin="https://127.0.0.1:49876", authority="127.0.0.1:49876"
                )
                transport._pair = SimpleNamespace(manager=manager, native=native_site)
                transport._listening = SimpleNamespace(_scope=scope.identity)
                transport._resident_ready = scope.identity
                events = []
                approved = [True]
                workers = Mock()
                workers.admit.return_value = activity
                coordinator = SimpleNamespace(
                    _active=SimpleNamespace(
                        registration=(manager, None, use),
                        exchange=SimpleNamespace(identity=attempt.exchange),
                    ),
                    _manager=manager,
                    _workers=workers,
                    _worker_current=lambda *_: True,
                )
                transport._state = SimpleNamespace(
                    coordinator=coordinator,
                    _lock=Lock(),
                    _chat_send_blocked=False,
                    _send_gate=stock_send.Gate(),
                    _live=lambda: True,
                    _chat=attempt.admission,
                    _chat_active=attempt,
                    _chat_reads_current=lambda: approved[0],
                )
                body = b'data: {"type":"log.synced","aggregateID":"ses_reviewed","seq":3}\n\n'
                transport._exchange = Mock(
                    return_value=(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
                )

                def verify(candidate, get, log):
                    self.assertIs(candidate, turn)
                    get("/api/session/active")
                    self.assertEqual(
                        log(pair_transport.studio_send._LOG_PROBE), (3, [])
                    )
                    events.append("proof")
                    if case == "ambiguous-proof":
                        raise native.NativePairError()
                    return case != "incomplete-turn"

                def retire():
                    self.assertIs(transport._native_turn, turn)
                    self.assertFalse(transport._native_turn_verified)
                    events.append("retire")
                    return case != "relay-not-retired"

                def complete(worker, token, *, confirmed):
                    self.assertIs(worker, use)
                    self.assertIs(token, activity)
                    self.assertIs(transport._native_turn, turn)
                    self.assertFalse(transport._native_turn_verified)
                    events.append("complete")
                    if case == "read-grant-revoked":
                        approved[0] = False
                    if case == "native-review-lost":
                        owner.native_send_review = None
                    if case == "different-ack":
                        turn.ident = "msg_replaced"
                    return confirmed and case != "count-not-retired"

                def transcript(get, *_, **__):
                    get("/fixture/transcript")
                    return {"messages": []}

                workers.complete.side_effect = complete
                transport._verify_native_turn = verify
                process = SimpleNamespace(start=Mock(), retire=retire)
                counted = SimpleNamespace(
                    process=process, cancelled=Event(), wake=Mock()
                )
                peer = Mock()
                with (
                    patch.object(
                        pair_transport, "_Counted", return_value=counted
                    ) as create_count,
                    patch.object(
                        pair_transport, "ChatPeer", return_value=peer
                    ) as create_peer,
                    patch.object(
                        pair_transport, "_auth", return_value=(_PASSWORD, _BASIC)
                    ) as auth,
                    patch.object(
                        pair_transport.conversation,
                        "_conversation",
                        side_effect=transcript,
                    ),
                ):
                    result = transport._run_chat(
                        attempt, deadline=monotonic() + 3, current=lambda: True
                    )

                create_count.assert_called_once()
                create_peer.assert_called_once()
                auth.assert_called_once_with(owner)
                workers.admit.assert_called_once()
                transport._exchange.assert_called_once()
                log_call = transport._exchange.call_args
                self.assertIs(log_call.args[0], scope)
                self.assertIs(log_call.kwargs["workers"], workers)
                self.assertIs(log_call.kwargs["use"], use)
                self.assertIn(b"&follow=false HTTP/1.1\r\n", log_call.args[1])
                self.assertIn(b"Connection: close\r\n", log_call.args[1])
                self.assertEqual(
                    [call.args[0] for call in peer.query.call_args_list],
                    ["/fixture/transcript", "/api/info", "/api/session/active"],
                )
                self.assertEqual(events, ["proof", "retire", "complete"])
                self.assertEqual(
                    result,
                    None
                    if expected is None
                    else {"messages": [], "turnStatus": expected},
                )
                self.assertIs(
                    transport._native_turn, None if expected == "verified" else turn
                )


class ReviewedStockModelNoopTests(unittest.TestCase):
    def test_only_the_current_reviewed_default_gets_a_read_backed_204(self):
        project, directory = "project", "/work/project"
        site = SimpleNamespace(origin="https://127.0.0.1:49876")
        profile = stock_session.selected_session(site.origin, "ses_reviewed", directory)
        review = SimpleNamespace(
            root=profile.session, provider_id="approved", model_id="exact"
        )
        model = {"id": review.model_id, "providerID": review.provider_id}
        root = {
            "id": profile.session,
            "projectID": project,
            "location": {"directory": directory},
            "time": {"created": 1, "updated": 2},
            "model": {**model, "variant": "default"},
        }
        response, pairing, entry, worker = object(), object(), object(), object()
        document = SimpleNamespace(response=response, pairing=pairing)
        proof = SimpleNamespace(profile=profile, project=project, cookie=_COOKIE)
        chat = possession._ChatAdmission(document, object(), proof, b"")
        scope = SimpleNamespace(
            owner=SimpleNamespace(native_send_review=review),
            identity=SimpleNamespace(version=composer.VERSION),
        )
        transport = object.__new__(pair_transport.OriginalPairTransport)
        transport._resident_lease = scope
        transport._native_send_review = review
        transport._selected, transport._selected_project = profile, project
        transport._stock_cookie_digest = sha256(_COOKIE.encode("ascii")).digest()
        transport._listening = SimpleNamespace(_scope=scope)
        transport._relay_scope = Mock(return_value=scope)
        transport._paired_for = Mock(return_value=pairing)
        transport._exchange = Mock(
            side_effect=AssertionError("unexpected outbound setter")
        )
        coordinator = SimpleNamespace(
            _workers=object(), _worker_current=lambda *_: True
        )
        transport._native_worker = Mock(return_value=(coordinator, worker, site))
        target = composer.target(profile, "model", mutation=True)

        for case in (
            "match",
            "changed-choice",
            "named-variant",
            "alias",
            "staged-revert",
            "pending",
            "native-pending",
            "unsettled",
            "uncertain",
            "revoked",
            "revoked-after-read",
            "changed-root",
        ):
            with self.subTest(case=case):
                reply_root = json.loads(json.dumps(root))
                chosen = dict(model)
                if case == "changed-choice":
                    chosen["id"] = "other"
                if case == "named-variant":
                    chosen["variant"] = "high"
                if case == "staged-revert":
                    reply_root["revert"] = {"messageID": "msg_existing"}
                if case == "unsettled":
                    reply_root["time"].update(busy=2, idle=1)
                picked = composer.choice(
                    json.dumps({"model": chosen}).encode("ascii"), "model"
                )
                attempt = possession._StockComposerAttempt(
                    response,
                    pairing,
                    object(),
                    entry,
                    target,
                    profile,
                    project,
                    "model",
                    picked,
                )
                approved = [case != "revoked"]
                state = transport._state = SimpleNamespace(
                    _lock=Lock(),
                    _stock_entry=entry,
                    _chat=chat,
                    _chat_requires_read_grant=True,
                    _live=lambda: True,
                    _return_current=lambda candidate: candidate is attempt,
                    _chat_reads_current=lambda: approved[0],
                    _chat_write_active=lambda: False,
                    _chat_send_blocked=False,
                    _send_gate=stock_send.Gate(),
                    _composer_gate=composer.Gate(),
                )
                state._composer_gate.choosing = attempt
                state._send_gate.unconfirmed = case == "uncertain"
                transport._native_turn = object() if case == "pending" else None
                native_reads = {
                    "/api/location": {
                        "directory": directory,
                        "project": {
                            "directory": directory,
                            "canonical": directory,
                            "id": project,
                        },
                    },
                    profile.detail.decode("ascii"): {"data": reply_root},
                    composer.target(profile, "provider").decode("ascii"): {
                        "location": {"directory": directory},
                        "data": [
                            {"id": review.provider_id, "activation": "enabled"},
                        ],
                    },
                    composer.target(profile, "model").decode("ascii"): {
                        "location": {"directory": directory},
                        "data": [
                            {
                                **model,
                                "modelID": "aliased"
                                if case == "alias"
                                else review.model_id,
                                "enabled": True,
                                "status": "active",
                            }
                        ],
                    },
                    "/api/session/active": {"data": {}},
                    profile.detail.decode("ascii") + "/inbox": {
                        "data": [{"id": "msg_pending"}]
                        if case == "native-pending"
                        else []
                    },
                }

                @contextmanager
                def reader(_, cookie, workers, use, deadline, current):
                    self.assertTrue(current(deadline))

                    def get(path, limit=None):
                        value = json.loads(json.dumps(native_reads[path]))
                        if case == "changed-root" and path.endswith("/inbox"):
                            reply_root["time"]["updated"] = 3
                        return value

                    yield None, get, None
                    if case == "revoked-after-read":
                        approved[0] = False

                with patch.object(transport, "_native_turn_reader", reader):
                    result = transport._composer_stock(
                        attempt, _COOKIE, deadline=monotonic() + 1, current=lambda: True
                    )
                self.assertIs(result.attempt, attempt)
                if case == "match":
                    composer.check_ack(result.raw, site)
                else:
                    self.assertEqual(result.raw, composer.REFUSED)
                transport._exchange.assert_not_called()


def json_reply(value):
    body = json.dumps(value).encode("ascii")
    return (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    ).encode() + body


class ReviewedWorkspaceEnqueueTests(unittest.TestCase):
    def test_native_mint_evidence_is_specific_to_original_review_and_retirement(self):
        transport = object.__new__(pair_transport.OriginalPairTransport)
        review = NativeSendReview("ses_reviewed", "approved", "reviewed")
        transport._native_send_review = review
        transport._native_send_ready = None
        transport._mint_count = transport._send_observer = None
        owner = SimpleNamespace(native_send_review=review)
        transport._resident_lease = SimpleNamespace(owner=owner)
        self.assertFalse(transport.reviewed_send_ready())
        transport._native_send_ready = review
        self.assertTrue(transport.reviewed_send_ready())
        transport._send_observer = object()
        self.assertTrue(transport.reviewed_send_ready())
        self.assertFalse(transport.mint_retired)
        transport._mint_count = object()
        self.assertFalse(transport.reviewed_send_ready())
        transport._mint_count = transport._send_observer = None
        owner.native_send_review = NativeSendReview(
            "ses_reviewed", "approved", "reviewed"
        )
        self.assertFalse(transport.reviewed_send_ready())

    def test_provider_and_model_snapshots_require_the_exact_scoped_choice(self):
        profile = stock_session.selected_session(
            "http://127.0.0.1:49876", "ses_reviewed", "/work/project"
        )
        review = NativeSendReview(profile.session, "approved", "reviewed")
        providers = [{"id": "approved", "activation": "enabled"}]
        models = [
            {
                "id": "reviewed",
                "providerID": "approved",
                "modelID": "reviewed",
                "status": "active",
                "enabled": True,
            }
        ]
        for case, provider_rows, model_rows, expected in (
            ("stock", providers, models, True),
            ("cold-provider", [], models, False),
            ("cold-model", providers, [], False),
            ("another-provider", providers + [{"id": "other"}], models, None),
            ("alias", [{**providers[0], "canonical": "other"}], models, None),
            ("another-model", providers, [{**models[0], "id": "other"}], None),
            ("upstream-alias", providers, [{**models[0], "modelID": "other"}], None),
            ("model-disabled", providers, [{**models[0], "enabled": False}], None),
            ("duplicate-model", providers, models * 2, None),
        ):
            with self.subTest(case=case):

                def get(path, limit):
                    kind = "provider" if path.startswith("/api/provider?") else "model"
                    self.assertEqual(
                        path,
                        pair_transport.composer.target(profile, kind).decode("ascii"),
                    )
                    self.assertEqual(limit, pair_transport.composer.LIMITS[kind])
                    return {
                        "location": {"directory": profile.directory},
                        "data": provider_rows if kind == "provider" else model_rows,
                    }

                self.assertIs(
                    pair_transport._reviewed_catalogs(get, profile, review), expected
                )

    def test_both_composers_recheck_under_admission_before_any_queue_write(self):
        for workspace_only in (False, True):
            for surface in ("Chat", "Original"):
                for drift in (None, "providerID", "id", "active", "archived"):
                    with self.subTest(
                        workspace_only=workspace_only, surface=surface, drift=drift
                    ):
                        self.check_enqueue(workspace_only, surface, drift)

    def check_enqueue(self, workspace_only, surface, drift):
        site = SimpleNamespace(
            origin="https://127.0.0.1:49876", authority="127.0.0.1:49876"
        )
        profile = stock_session.selected_session(
            site.origin, "ses_reviewed", "/work/project"
        )
        cookie = native._cookie_name(site.authority) + "=" + _COOKIE
        detail = profile.detail.decode("ascii")
        review = NativeSendReview(profile.session, "approved", "reviewed")
        root = {
            "id": profile.session,
            "projectID": "project",
            "location": {"directory": profile.directory},
            "time": {"created": 1, "updated": 1},
            "model": {
                "id": review.model_id,
                "providerID": review.provider_id,
                "variant": "default",
            },
        }
        live_root = json.loads(json.dumps(root))
        if drift in {"providerID", "id"}:
            live_root["model"][drift] = "different"
        elif drift == "archived":
            live_root["time"]["archived"] = 2
        ack_id = "msg_" + "1" * 26
        text = f"synthetic {surface} draft"
        payload = {"text": text}
        ack = {
            "data": {
                "id": ack_id,
                "sessionID": profile.session,
                "type": "user",
                "time": {"created": 2},
                "payload": payload,
                "delivery": "queue",
            }
        }
        posted = []
        reads = []
        in_admission = False

        @contextmanager
        def admission(path, *, timeout):
            nonlocal in_admission
            self.assertEqual(path, Path("/synthetic/workspace"))
            self.assertFalse(in_admission)
            in_admission = True
            try:
                yield
            finally:
                in_admission = False

        def query(path, *, body=None):
            self.assertTrue(in_admission)
            if body is not None:
                self.assertEqual(path, detail + "/prompt")
                self.assertEqual(
                    json.loads(body),
                    {"text": text, "delivery": "queue", "resume": True},
                )
                peer.post_attempted = True
                posted.append(body)
                return ack
            reads.append(path)
            return {
                detail: {"data": live_root},
                detail + "/inbox": {"data": []},
                "/api/session/active": {
                    "data": {profile.session: {"type": "running"}}
                    if drift == "active"
                    else {}
                },
            }[path]

        transport = object.__new__(pair_transport.OriginalPairTransport)
        owner = transport._owner = SimpleNamespace(
            native_send_review=review,
            owner=SimpleNamespace(path=Path("/synthetic/workspace")),
        )
        identity = SimpleNamespace(version="2.4.1")
        transport._resident_lease = SimpleNamespace(owner=owner, identity=identity)
        transport._resident_ready = identity
        transport._listening = SimpleNamespace(_scope=identity)
        transport._workspace_only = workspace_only
        transport._native_send_review = review
        transport._native_send_ready = review
        transport._mint_count = None
        transport._native_turn = None
        transport._selected, transport._selected_project = profile, "project"
        transport._stock_cookie_digest = sha256(cookie.encode("ascii")).digest()
        manager, use, exchange = object(), object(), object()
        response, pairing, entry = object(), object(), object()
        transport._pair = SimpleNamespace(manager=manager, native=site)
        transport._paired_for = Mock(return_value=pairing)
        workers = Mock()
        coordinator = SimpleNamespace(
            _active=SimpleNamespace(
                registration=(manager, None, use),
                exchange=SimpleNamespace(identity=exchange),
            ),
            _manager=manager,
            _workers=workers,
            _worker_current=lambda *_: True,
        )
        transport._native_worker = Mock(return_value=(coordinator, use, site))
        state = transport._state = SimpleNamespace(
            coordinator=coordinator,
            _lock=Lock(),
            _live=lambda: True,
            _chat_send_blocked=False,
            _send_gate=stock_send.Gate(),
            _composer_gate=None,
            _stock_entry=entry,
        )
        state._chat_write_active = lambda: state._chat_active is not None
        peer = Mock(post_attempted=False)
        peer.query.side_effect = query
        transport._native_turn_baseline = Mock(return_value=root)

        @contextmanager
        def reader(turn, *_args, **_kwargs):
            self.assertIs(turn.review, review)
            self.assertIs(turn.profile, profile)
            yield None, query, None

        transport._native_turn_reader = reader
        if surface == "Chat":
            proof = SimpleNamespace(profile=profile, project="project", cookie=cookie)
            state._chat = SimpleNamespace(proof=proof)
            attempt = state._chat_active = possession._ChatAttempt(
                state._chat, exchange, text
            )
            with (
                patch.object(pair_transport, "ChatPeer", return_value=peer),
                patch.object(pair_transport, "_Counted") as counted,
                patch.object(pair_transport.workspace_control, "admission", admission),
            ):
                counted.return_value.cancelled = Event()
                workers.complete.return_value = True
                result = transport._run_chat(
                    attempt, deadline=monotonic() + 2, current=lambda: True
                )
            self.assertEqual(result, "queued" if drift is None else "refused")
        else:
            prompt = stock_send.parse(
                json.dumps(
                    {
                        "id": ack_id,
                        "text": text,
                        "files": [],
                        "agents": [],
                        "skills": [],
                        "delivery": "queue",
                        "metadata": {
                            "displayText": text,
                            "comments": [],
                            "attachments": [],
                            "agent": "build",
                            "model": {
                                "providerID": review.provider_id,
                                "modelID": review.model_id,
                            },
                        },
                    }
                ).encode()
            )
            payload["metadata"] = prompt.metadata()
            attempt = state._send_gate.active = possession._StockSendAttempt(
                response,
                pairing,
                exchange,
                entry,
                stock_send.target(profile),
                profile,
                "project",
                prompt,
            )
            state._chat_active = None
            state._return_current = lambda candidate: candidate is attempt

            def forward(_scope, wire, *_args, dispatched, admit_effect, **_kwargs):
                self.assertTrue(admit_effect)
                with admission(owner.owner.path, timeout=1):
                    dispatched()
                    self.assertEqual(wire.partition(b"\r\n\r\n")[2], prompt.raw)
                    posted.append(wire)
                return json_reply(ack)

            transport._exchange = Mock(side_effect=forward)
            with patch.object(
                pair_transport, "_auth", return_value=(_PASSWORD, _BASIC)
            ):
                result = transport._send_stock(
                    attempt, cookie, deadline=monotonic() + 2, current=lambda: True
                )
                replay = transport._send_stock(
                    attempt, cookie, deadline=monotonic() + 2, current=lambda: True
                )
            self.assertEqual(
                result.raw, json_reply(ack) if drift is None else stock_send.REFUSED
            )
            self.assertEqual(replay.raw, stock_send.USED)
        self.assertEqual(len(posted), int(drift is None))
        expected_reads = ["/api/session/active"]
        if drift != "active":
            expected_reads.extend((detail + "/inbox", detail))
        self.assertEqual(reads, expected_reads)
        turn = transport._native_turn
        self.assertIsNone(turn.retired)
        self.assertEqual(turn.ident, ack_id if drift is None else None)
        workers.on_retirement.assert_called_once()
        retired_use, retire = workers.on_retirement.call_args.args
        self.assertIs(retired_use, use)
        self.assertTrue(retire(True))
        self.assertIs(transport._native_turn, turn if drift is None else None)


class FixtureBackend:
    def __init__(
        self,
        stack,
        *,
        directory,
        wrong_pid=False,
        entry=_ENTRY_REPLY,
        assets=None,
        selected=None,
    ):
        self.socket = stack.enter_context(socket.socket())
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(4)
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self.directory = directory
        self.stopped = Event()
        self.event_closed = Event()
        self.requests = []
        self.raw = None
        self.last_reply = None
        self.error = None
        self.wrong_pid = wrong_pid
        self.entry = entry
        self.assets = {} if assets is None else assets
        self.selected = selected
        self.session_replies = {}
        self.prompt_handler = None
        self.choice_handlers = {}
        self.concurrent_events = False
        self.event_thread = None
        self.thread = Thread(target=self.serve, daemon=True)
        self.thread.start()
        stack.callback(self.close)

    def close(self):
        self.stopped.set()
        self.thread.join(3)
        if self.event_thread is not None:
            self.event_thread.join(3)

    def wait_event_close(self, stream, timeout):
        with stream:
            stream.settimeout(timeout)
            if stream.recv(1):
                raise ValueError("Browser input reached the event peer.")
            self.event_closed.set()

    def watch_event_close(self, stream):
        try:
            self.wait_event_close(stream, 12)
        except Exception as error:
            self.error = error

    def serve(self):
        try:
            while not self.stopped.is_set():
                try:
                    stream, _ = self.socket.accept()
                except socket.timeout:
                    continue
                with stream:
                    stream.settimeout(2)
                    head = bytearray()
                    while b"\r\n\r\n" not in head and len(head) <= 1024:
                        chunk = stream.recv(1024)
                        if not chunk:
                            return
                        head.extend(chunk)
                    prefix, _, body = bytes(head).partition(b"\r\n\r\n")
                    start, *fields = prefix.decode("ascii").split("\r\n")
                    headers = dict(line.split(": ", 1) for line in fields)
                    self.requests.append((start, headers))
                    mutation = (
                        self.prompt_handler
                        if start.startswith("POST ")
                        and start.endswith("/prompt HTTP/1.1")
                        else self.choice_handlers.get(start)
                    )
                    if mutation is not None:
                        length = int(headers["Content-Length"])
                        while len(body) < length:
                            chunk = stream.recv(length - len(body))
                            if not chunk:
                                raise ValueError("Incomplete synthetic prompt.")
                            body += chunk
                        stream.sendall(mutation(start, headers, body))
                        continue
                    if start == "GET /api/event HTTP/1.1":
                        if (
                            headers.get("Authorization") is not None
                            or headers.get("Cookie")
                            != native._cookie_name(headers["Host"]) + "=" + _COOKIE
                            or headers.get("Accept") != "text/event-stream"
                        ):
                            raise ValueError("Unexpected event credentials.")
                        stream.sendall(_EVENT_REPLY)
                        # Do not finish native output until the registered
                        # browser worker disconnects and OGD closes this peer.
                        if self.concurrent_events:
                            self.event_thread = Thread(
                                target=self.watch_event_close,
                                args=(stream.dup(),),
                                daemon=True,
                            )
                            self.event_thread.start()
                        else:
                            self.wait_event_close(stream, 2)
                        continue
                    self.last_reply = self.reply(start, headers)
                    stream.sendall(self.last_reply)
        except Exception as error:
            self.error = error

    def reply(self, start, headers):
        auth, cookie = headers.get("Authorization"), headers.get("Cookie")
        if (
            self.selected is not None
            and start == f"GET /api/session/{self.selected} HTTP/1.1"
            and auth == _BASIC
            and cookie is None
            and headers.get("Accept") == "application/json"
        ):
            return json_reply(
                {
                    "data": {
                        "id": self.selected,
                        "projectID": "global",
                        "location": {"directory": self.directory},
                        "time": {"created": 1, "updated": 2},
                    }
                }
            ).replace(
                b"Connection: close\r\n",
                b"Vary: Origin, Accept-Encoding\r\nConnection: close\r\n",
                1,
            )
        if (
            auth is None
            and cookie == native._cookie_name(headers["Host"]) + "=" + _COOKIE
        ):
            if start in self.session_replies:
                accept, response = self.session_replies[start]
                if headers.get("Accept") != accept:
                    raise ValueError("Unexpected session read headers.")
                return response
            if start == "GET /api/location HTTP/1.1":
                return json_reply(
                    {
                        "directory": self.directory,
                        "project": {"id": "global", "directory": "/", "canonical": "/"},
                    }
                )
            if start == "GET /api/project HTTP/1.1":
                return json_reply(
                    [
                        {
                            "id": "global",
                            "canonical": "/",
                            "sandboxes": [],
                            "time": {"created": 1, "updated": 1, "active": 1},
                        }
                    ]
                )
        if (
            start == "GET / HTTP/1.1"
            and auth is None
            and cookie == native._cookie_name(headers["Host"]) + "=" + _COOKIE
            and headers.get("Accept") == "text/html"
        ):
            return self.entry
        asset = self.assets.get(start)
        if asset is not None:
            accept, response = asset
            if (
                auth is None
                and cookie == native._cookie_name(headers["Host"]) + "=" + _COOKIE
                and headers.get("Accept") == accept
            ):
                return response
        if start == "GET /api/info HTTP/1.1":
            if (
                auth == _BASIC
                and cookie is None
                or (
                    auth is None
                    and cookie == native._cookie_name(headers["Host"]) + "=" + _COOKIE
                )
            ):
                return json_reply(
                    {
                        "version": "2.4.1",
                        "pid": _PID + int(self.wrong_pid and cookie is not None),
                        "hostname": "synthetic",
                        "urls": [self.endpoint],
                        "paths": {"tmp": "/tmp/synthetic"},
                        "capabilities": {"persistentPty": True},
                    }
                )
            return b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        if start == "POST /api/pair HTTP/1.1" and auth == _BASIC and cookie is None:
            return json_reply({"code": _CODE, "expires_in": 300})
        if (
            start == f"GET /auth/connect/{_CODE} HTTP/1.1"
            and auth is None
            and cookie is None
        ):
            self.raw = (
                "HTTP/1.1 302 Found\r\nLocation: /\r\n"
                f"Set-Cookie: {native._cookie_name(headers['Host'])}={_COOKIE}; "
                "Max-Age=2592000; Path=/; HttpOnly; SameSite=Lax\r\n"
                f"Access-Control-Allow-Origin: {headers['Origin']}\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n"
            ).encode()
            return self.raw
        raise ValueError("Unexpected synthetic request.")


class OriginalPairTransportTests(GuestOwnerFixture, unittest.TestCase):
    def pair(
        self,
        stack,
        *,
        nonzero=None,
        wrong_pid=False,
        entry=_ENTRY_REPLY,
        assets=None,
        selected=None,
    ):
        backend = FixtureBackend(
            stack,
            directory=self.owner.box.container_project(self.data),
            wrong_pid=wrong_pid,
            entry=entry,
            assets=assets,
            selected=selected,
        )
        proof = self.seal(stack, endpoint=backend.endpoint)
        allocation = ports.DualReservations()
        stack.callback(allocation.close)
        pair = allocation.take()
        transport = pair_transport.OriginalPairTransport(proof, allocation, pair)
        original_command, OriginalProcess = duplex._command, duplex._DuplexProcess
        processes, phases = [], []
        test = self

        class CaptureProcess(OriginalProcess):
            def __init__(self):
                super().__init__()
                processes.append(self)

            def retire(self):
                retired = super().retire()
                if not retired and self._child.returncode == 7:
                    # Dispose of test-local pipes/pidfd on the original thread.
                    # Do not upgrade the retained transport verdict.
                    self.test_disposed = self._tunnel.abandon()
                return retired

        def direct(scope):
            command = original_command(scope)
            self.assertIs(scope.owner, proof)
            self.assertEqual(
                command[:10],
                [
                    "podman",
                    "exec",
                    "-i",
                    "--workdir",
                    "/",
                    scope.identity.container_id,
                    "/usr/bin/env",
                    "-i",
                    "PATH=/usr/bin:/bin",
                    "/usr/bin/python3",
                ],
            )
            self.assertEqual(command[-1], str(backend.port))
            self.assertEqual(command.environment, proof._engine_env)
            self.assertNotIn(_PASSWORD, str(command))
            state = transport._state
            if state is None:
                self.assertIs(transport._mint_count.process, processes[-1])
                phases.append("foreground")
            else:
                coordinator = state.coordinator
                row, _, use = coordinator._active.registration
                self.assertIs(row, coordinator._native)
                self.assertTrue(coordinator._workers.current(use))
                (activity,) = coordinator._workers._workers[use].activities.values()
                self.assertIs(activity.notice.wake.__self__.process, processes[-1])
                phases.append("frame")
            args = [sys.executable, *command[10:]]
            if len(processes) == nonzero:
                args[-2] = (
                    "try:\n    exec(" + repr(args[-2]) + ")\n"
                    "except SystemExit:\n    raise SystemExit(7)\n"
                )
            return test.owner.box.ContainerCommand(args, {})

        stack.enter_context(patch.object(duplex, "_command", side_effect=direct))
        stack.enter_context(patch.object(duplex, "_DuplexProcess", CaptureProcess))
        return backend, transport, pair, processes, phases

    def send(self, site, path, *fields, cookie=None):
        headers = () if cookie is None else (b"Cookie: " + cookie.encode("ascii"),)
        return self.read_reply(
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

    def read_reply(self, site, raw, *, limit=ingress.page._READ_PANELS_LIMIT + 4096):
        with socket.create_connection(site.address, timeout=5) as peer:
            peer.sendall(raw)
            with peer.makefile("rb") as stream:
                return stream.read(limit)

    def test_fixed_browser_pair_releases_only_foreground_approved_panels(self):
        binary = os.environ.get("OC_BOX_MANAGER_PAIR_CHROMIUM")
        if not binary:
            self.skipTest("Requires an explicitly selected private lab Chromium.")
        self.assertEqual([name for _, name in socket.if_nameindex()], ["lo"])
        from smoke_web_manager_bootstrap_browser import chromium
        from smoke_web_manager_same_tab_native import frame_context, frame_eval
        from smoke_web_manager_terminal_window import click

        with ExitStack() as stack:
            entry = (
                b'<!doctype html><html><p id="stock-entry">Synthetic entry</p></html>'
            )
            backend, transport, pair, _, _ = self.pair(stack, entry=_entry_reply(entry))
            state = transport.bind(
                before_mount=True,
                stock_mount=True,
                manager_workspace_reads=True,
                manager_page=True,
            )
            stack.callback(state.coordinator.drain_review)
            stack.callback(state.close)
            invitation = (
                base64.urlsafe_b64encode(state.take_invitation()).rstrip(b"=").decode()
            )
            self.assertTrue(state.coordinator.start())
            browser = stack.enter_context(
                chromium(
                    Path(binary),
                    loopback_names=(pair.manager.hostname, pair.native.hostname),
                )
            )
            context = browser.call("Target.createBrowserContext")["browserContextId"]
            _, session = browser.target(context)
            browser.call("Page.enable", session=session)
            browser.call(
                "Page.navigate",
                {"url": pair.manager.origin + "/studio#" + invitation},
                session=session,
            )
            try:
                browser.until(
                    lambda: browser.evaluate(
                        session,
                        """
                      document.getElementById("studio-launch")?.textContent ===
                        "Manager document verified. Type APPROVE in the launcher terminal, then select Show approved panels here."
                    """,
                    ),
                    "The fixed browser pairing did not verify the manager document.",
                )
            except RuntimeError:
                frame_count = browser.evaluate(
                    session, 'document.querySelectorAll("iframe").length'
                )
                self.fail(
                    f"Browser pairing stopped in {state._snapshot.phase.value}; "
                    f"frame={state._frame_offered}, script={state._frame_script_offered}, "
                    f"mount={state._mount_offered}, native requests={len(backend.requests)}, "
                    f"page/frame count={frame_count}."
                )
            self.assertTrue(
                browser.evaluate(
                    session,
                    """
              !location.hash && document.querySelectorAll("iframe").length === 1 &&
              document.getElementById("studio-status").hidden
            """,
                )
            )
            frame = frame_context(browser, session, pair.native.origin + "/")
            self.assertIsNotNone(frame)
            self.assertTrue(
                frame_eval(
                    browser,
                    session,
                    frame,
                    'document.getElementById("stock-entry")?.textContent === "Synthetic entry"',
                )
            )
            self.assertIsNotNone(state._mount_receipt)
            self.assertIsNotNone(state._document)
            self.assertIs(state._mount_receipt.response, state._document.response)
            self.assertIs(state._mount_receipt.pairing, state._document.pairing)
            self.assertIsNone(state._reads._grant)
            self.assertEqual(
                self.send(pair.manager, ingress.READ_CHALLENGE_PREFIX + b"status"), b""
            )
            click(browser, session, "#studio-approval-check")
            browser.until(
                lambda: browser.evaluate(
                    session,
                    """
                  !document.getElementById("studio-approval-check").disabled &&
                  document.getElementById("studio-status").hidden &&
                  document.getElementById("studio-approved-panels").hidden
                """,
                ),
                "The browser displayed a panel before foreground approval.",
            )
            approved = frozenset(
                {
                    access.Capability.STATUS,
                    access.Capability.SESSIONS,
                    access.Capability.STORAGE,
                }
            )

            def confirm(review, *, deadline, cancelled):
                self.assertIs(review.scope.service, state._owner._identity)
                self.assertEqual(review.capabilities, approved)
                self.assertEqual(review.project, self.data["project"])
                self.assertIn("not the native iframe", review.subject)
                self.assertFalse(cancelled())
                return review

            self.assertIsNotNone(
                state.approve_manager_reads(approved, confirm_local=confirm)
            )
            self.assertEqual(
                self.send(pair.manager, ingress.READ_CHALLENGE_PREFIX + b"status"), b""
            )
            stats = self.status_probes(stack, state)
            click(browser, session, "#studio-approval-check")
            browser.until(
                lambda: browser.evaluate(
                    session,
                    """
                  !document.getElementById("studio-status").hidden &&
                  Array.from(document.querySelectorAll("#studio-approved-panels button"),
                    node => node.textContent).join(",") === "Status,Sessions,Storage"
                """,
                ),
                "The manager did not display exactly the approved panels.",
            )
            click(browser, session, "#studio-status .workspace-manager-toolbar button")
            browser.until(
                lambda: browser.evaluate(
                    session,
                    """
                  document.getElementById("studio-status").textContent.includes("7.25%")
                """,
                ),
                "The approved Status proof did not return the scoped fixture reading.",
            )
            self.assertEqual(len(stats), 1)
            click(browser, session, "#studio-approved-panels button:nth-child(2)")
            self.assertTrue(
                browser.evaluate(
                    session,
                    """
              document.querySelector("#studio-status h2")?.textContent === "Sessions"
            """,
                )
            )
            click(browser, session, "#studio-approved-panels button:nth-child(3)")
            self.assertTrue(
                browser.evaluate(
                    session,
                    """
              document.querySelector("#studio-status h2")?.textContent === "Storage" &&
              !document.getElementById("studio-status").textContent.includes("Measure usage")
            """,
                )
            )
            self.assertEqual(
                self.send(pair.manager, ingress.READ_CHALLENGE_PREFIX + b"approval"),
                b"",
            )
            self.assertTrue(
                frame_eval(
                    browser,
                    session,
                    frame,
                    'document.getElementById("stock-entry")?.textContent === "Synthetic entry"',
                )
            )
            self.assertEqual(
                [line for line, _ in backend.requests],
                [
                    "GET /api/info HTTP/1.1",
                    "GET /api/info HTTP/1.1",
                    "POST /api/pair HTTP/1.1",
                    f"GET /auth/connect/{_CODE} HTTP/1.1",
                    "GET /api/info HTTP/1.1",
                    "GET /api/info HTTP/1.1",
                    "GET / HTTP/1.1",
                ],
            )
            self.assertIsNone(backend.error)
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_fixed_manager_page_serves_only_its_original_enrollment_exchange(self):
        with ExitStack() as stack:
            backend, transport, pair, _, _ = self.pair(stack)
            frame = Mock()
            state = transport.bind(
                frame=frame,
                before_mount=True,
                stock_mount=True,
                manager_status=True,
                manager_page=True,
            )
            stack.callback(state.coordinator.drain_review)
            stack.callback(state.close)
            invitation = state.take_invitation()
            self.assertTrue(state.coordinator.start())
            expected_native = len(backend.requests)  # Only the initial private mint.

            def get(path, site=pair.manager):
                return self.read_reply(site, wire(site, b"GET", path))

            def body(raw, mime):
                head, sep, data = raw.partition(b"\r\n\r\n")
                self.assertTrue(sep)
                self.assertTrue(head.startswith(b"HTTP/1.1 200 OK\r\n"))
                for header in (
                    b"Content-Type: " + mime,
                    f"Content-Length: {len(data)}".encode("ascii"),
                    b"Cache-Control: no-store",
                    b"X-Content-Type-Options: nosniff",
                    b"Connection: close",
                ):
                    self.assertIn(header, head.split(b"\r\n"))
                for secret in (_CODE, _COOKIE, _PASSWORD):
                    self.assertNotIn(secret.encode("ascii"), raw)
                self.assertNotIn(base64.urlsafe_b64encode(invitation).rstrip(b"="), raw)
                self.assertNotIn(b"Set-Cookie:", head)
                return head, data

            head, html = body(get(b"/studio"), b"text/html; charset=utf-8")
            self.assertIn(b"frame-ancestors 'none'", head)
            self.assertIn(b' id="studio-status" hidden', html)
            self.assertIn(ingress.page.SCRIPT_PATH, html)
            _, bootstrap = body(
                get(ingress.page.SCRIPT_PATH), b"text/javascript; charset=utf-8"
            )
            self.assertIn(b'from "./web_manager_read_panels.mjs";', bootstrap)
            self.assertRegex(
                bootstrap,
                rb"await prepareManagerWorkspaceApproval\(status, \{\s*enrollmentKey: key, slot,",
            )
            for path in ingress.page.TERMINAL_PATHS:
                self.assertEqual(get(path), b"")
            _, panels = body(
                get(ingress.page.PANELS_PATH), b"text/javascript; charset=utf-8"
            )
            self.assertIn(b"export async function mountApprovedManagerStatus", panels)
            self.assertIn(b'import "./web_manager_session_panel.mjs";', panels)
            self.assertIn(b'import("./web_manager_session_panel.mjs")', panels)
            self.assertLessEqual(len(panels), ingress.page._READ_PANELS_LIMIT)
            self.assertIn(b'from "./web_manager_logs_copy.mjs";', panels)
            logs_asset = ingress.page.LOGS_COPY_PATH
            _, logs_copy = body(get(logs_asset), b"text/javascript; charset=utf-8")
            self.assertIn(b"export function mountLogsCopy", logs_copy)
            self.assertEqual(get(logs_asset, pair.native), b"")
            self.assertEqual(get(logs_asset + b"?any=1"), b"")
            session_asset = ingress.page.SESSION_PANEL_PATH
            _, sessions = body(get(session_asset), b"text/javascript; charset=utf-8")
            self.assertIn(b"export function renderSessions", sessions)
            self.assertLessEqual(len(sessions), 32 * 1024)
            self.assertEqual(get(session_asset, pair.native), b"")
            self.assertEqual(get(session_asset + b"?any=1"), b"")
            self.assertEqual(get(ingress.page.SCRIPT_PATH, pair.native), b"")
            self.assertEqual(get(ingress.page.SCRIPT_PATH + b"?any=1"), b"")

            key = b"k" * 32
            enroll = ((b"invite", invitation), (b"key", key))
            _, slot_word = body(
                self.send(pair.manager, b"/studio", *enroll), b"text/plain"
            )
            self.assertEqual(len(slot_word), 43)
            slot = base64.urlsafe_b64decode(slot_word + b"=")
            self.assertEqual(state._slot, slot)
            self.assertEqual(
                state._read_key,
                hmac.digest(
                    key, b"oc-box/studio-manager/read-key/v1\0" + slot, "sha256"
                ),
            )
            self.assertEqual(self.send(pair.manager, b"/studio", *enroll), b"")
            self.assertEqual(get(b"/studio"), b"")  # No reload or re-enrollment.
            self.assertEqual(get(session_asset), b"")  # Same-document module map only.
            self.assertEqual(get(logs_asset), b"")
            self.assertEqual(
                self.send(pair.manager, ingress.READ_CHALLENGE_PREFIX + b"status"), b""
            )
            self.assertEqual(
                self.send(pair.manager, ingress.READ_CHALLENGE_PREFIX + b"sessions"),
                b"",
            )
            frame.assert_not_called()
            self.assertEqual(len(backend.requests), expected_native)
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def exchange(
        self,
        stack,
        transport,
        pair,
        *,
        document=None,
        native_return=False,
        before_mount=False,
        stock_mount=False,
        stock_events=False,
        stock_session=None,
        stock_send=False,
        stock_composer=False,
        manager_read=None,
        manager_status=False,
        manager_settings=False,
    ):
        events, wrong_role = [], []

        def event(value, *, deadline):
            events.append(value)
            if value.operation is ingress.Operation.ENROLL:
                running = state.coordinator
                attempt = possession.NativeAttempt(
                    running._listening,
                    running._active.exchange.identity,
                    pair.native.origin,
                    _CODE,
                )
                try:
                    transport._redeem(attempt, deadline=deadline, current=lambda: True)
                except native.NativePairError:
                    wrong_role.append(True)

        state = transport.bind(
            manager=event,
            frame=event,
            document=document,
            native_return=native_return,
            before_mount=before_mount,
            stock_mount=stock_mount,
            stock_events=stock_events,
            stock_session=stock_session,
            stock_send=stock_send,
            stock_composer=stock_composer,
            manager_read=manager_read,
            manager_status=manager_status,
            manager_settings=manager_settings,
        )
        stack.callback(state.coordinator.drain_review)
        stack.callback(state.close)
        invite = state.take_invitation()
        self.assertTrue(state.coordinator.start())
        key, opening = b"k" * 32, b"o" * 32
        self.assertEqual(
            self.send(
                pair.manager, ingress.MANAGER_PATH, (b"invite", invite), (b"key", key)
            ),
            b"",
        )
        slot = events.pop(0).value
        self.enrolled_slot = slot
        self.assertEqual(wrong_role, [True])
        commitment = possession._frame_commitment(slot, opening)
        self.assertEqual(
            self.send(
                pair.manager,
                ingress.MANAGER_PATH,
                (b"slot", slot),
                (b"commitment", commitment),
                (b"proof", possession._proof(key, b"pin", slot, commitment)),
            ),
            b"",
        )
        binding = events.pop(0).value
        result = self.send(
            pair.native,
            ingress.NATIVE_PATH,
            (b"binding", binding),
            (b"opening", opening),
        )
        return state, result

    def postpair(
        self,
        stack,
        *,
        wrong_pid=False,
        native_return=False,
        before_mount=False,
        stock_mount=False,
        stock_events=False,
        stock_session=None,
        stock_send=False,
        stock_composer=False,
        manager_read=None,
        manager_status=False,
        manager_settings=False,
    ):
        self.token = workspace_control.capture(self.path)
        self.owner = type(self.owner)(
            self.owner.box, self.path, self.data, guest_stop_token=self.token
        )
        backend, transport, pair, _, _ = self.pair(
            stack, wrong_pid=wrong_pid, selected=stock_session
        )
        challenges = []

        def document(challenge, *, deadline):
            challenges.append(challenge)

        state, raw = self.exchange(
            stack,
            transport,
            pair,
            document=document,
            native_return=native_return,
            before_mount=before_mount,
            stock_mount=stock_mount,
            stock_events=stock_events,
            stock_session=stock_session,
            stock_send=stock_send,
            stock_composer=stock_composer,
            manager_read=manager_read,
            manager_status=manager_status,
            manager_settings=manager_settings,
        )
        self.assertEqual(raw, b"" if wrong_pid else backend.raw)
        self.postpair_backend = backend
        return state, transport, pair, challenges

    def mount_challenge(self, pair, cookie):
        raw = self.send(
            pair.native,
            ingress.MOUNT_CHALLENGE_PATH,
            (b"slot", self.enrolled_slot),
            cookie=cookie,
        )
        self.assertTrue(raw.startswith(b"HTTP/1.1 200 OK\r\n"))
        head, sep, body = raw.partition(b"\r\n\r\n")
        self.assertTrue(sep)
        self.assertIn(b"Content-Length: 43\r\n", head)
        self.assertNotIn(b"Set-Cookie:", head)
        self.assertEqual(len(body), 43)
        return base64.urlsafe_b64decode(body + b"=")

    def mount_confirm(
        self, pair, cookie, nonce, opening=b"o" * 32, *, path=ingress.MOUNT_CONFIRM_PATH
    ):
        # This is the exact lab wire transcript, spelled independently.
        proof = hmac.digest(
            opening,
            b"oc-box/studio-manager/before-mount/v1\0" + self.enrolled_slot + nonce,
            "sha256",
        )
        return self.send(
            pair.native,
            path,
            (b"challenge", nonce),
            (b"proof", proof),
            cookie=cookie,
        )

    def test_stock_event_stream_delivers_before_eof_and_retires_on_browser_close(self):
        with ExitStack() as stack:
            state, _, pair, _ = self.postpair(
                stack, before_mount=True, stock_mount=True, stock_events=True
            )
            backend = self.postpair_backend
            cookie = native._cookie_name(pair.native.authority) + "=" + _COOKIE
            headers = (b"Cookie: " + cookie.encode("ascii"), b"Accept: */*")
            nonce = self.mount_challenge(pair, cookie)
            self.assertEqual(
                self.mount_confirm(pair, cookie, nonce, path=b"/"), _ENTRY_REPLY
            )
            before = len(backend.requests)
            self.assertEqual(
                self.read_reply(
                    pair.native,
                    wire(
                        pair.native,
                        b"GET",
                        b"/api/event?types=server.connected",
                        headers=headers,
                    ),
                ),
                b"",
            )
            self.assertEqual(len(backend.requests), before)
            with socket.create_connection(pair.native.address, timeout=5) as peer:
                peer.sendall(wire(pair.native, b"GET", b"/api/event", headers=headers))
                with peer.makefile("rb") as stream:
                    self.assertEqual(stream.read(len(_EVENT_REPLY)), _EVENT_REPLY)
                    self.assertFalse(backend.event_closed.is_set())
            self.assertTrue(backend.event_closed.wait(3))
            self.assertEqual(
                [path for path, _ in backend.requests[before:]],
                ["GET /api/info HTTP/1.1", "GET /api/event HTTP/1.1"],
            )
            self.assertIsNone(backend.error)
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_stock_selected_session_reads_on_original_worker_after_connected(self):
        session = b"ses_synthetic_root"
        detail = b"/api/session/" + session
        location_query = b"?location%5Bdirectory%5D="
        children = b"/api/session?limit=200&order=desc&parentID=" + session
        message = detail + b"/message?limit=40&order=desc"
        inbox = detail + b"/inbox"
        active, project, info = b"/api/session/active", b"/api/project", b"/api/info"

        def line(path):
            return f"GET {path.decode('ascii')} HTTP/1.1"

        with ExitStack() as stack:
            entry = _ENTRY.ljust(9401, b" ")
            entry_reply = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                b"Transfer-Encoding: chunked\r\nVary: Origin, Accept-Encoding\r\n"
                b"Connection: close\r\nCache-Control: no-cache\r\n"
                b"X-Content-Type-Options: nosniff\r\nContent-Security-Policy: "
                + pair_transport._CHUNKED_ENTRY_CSP.encode("ascii")
                + b"\r\n\r\n24b9\r\n"
                + entry
                + b"\r\n0\r\n\r\n"
            )
            # Substitute synthetic entry bytes for the pin, not the admission check.
            stack.enter_context(
                patch.object(pair_transport, "_ENTRY_SHA256", sha256(entry).hexdigest())
            )
            state, _, pair, _ = self.postpair(
                stack,
                before_mount=True,
                stock_mount=True,
                stock_events=True,
                stock_session=session.decode("ascii"),
            )
            backend = self.postpair_backend
            for refused_entry in (
                entry_reply.replace(
                    b"Transfer-Encoding: chunked\r\n",
                    b"Transfer-Encoding: chunked\r\nContent-Length: 9401\r\n",
                ),
                entry_reply[:-2] + b"Trailer: x\r\n\r\n",
                entry_reply.replace(b"24b9\r\n", b"24b9;ext=1\r\n"),
                entry_reply.replace(
                    b"media-src 'self' data:;", b"media-src 'self' https:;"
                ),
            ):
                with self.assertRaises(native.NativePairError):
                    pair_transport._checked_stock_reply(
                        refused_entry,
                        pair.native,
                        html=True,
                        selected=state._selected_session,
                    )
            backend.concurrent_events = True
            cookie = native._cookie_name(pair.native.authority) + "=" + _COOKIE
            cookie_header = b"Cookie: " + cookie.encode("ascii")
            server_key = base64.urlsafe_b64encode(pair.native.origin.encode()).rstrip(
                b"="
            )
            mount = b"/server/" + server_key + b"/session/" + session
            loc = {"directory": backend.directory}
            location_query += quote_plus(backend.directory).encode("ascii")
            location, vcs = (
                b"/api/location" + location_query,
                b"/api/vcs" + location_query,
            )
            root = {
                "id": session.decode("ascii"),
                "projectID": "global",
                "location": loc,
                "time": {"created": 1, "updated": 2},
            }
            bodies = {
                active: {"data": {}},
                project: [
                    {
                        "id": "global",
                        "canonical": "/",
                        "sandboxes": [],
                        "time": {"created": 1, "updated": 2, "active": 2},
                    }
                ],
                location: {
                    **loc,
                    "project": {"id": "global", "directory": "/", "canonical": "/"},
                },
                vcs: {"location": loc, "data": {"branch": {"current": "fixture"}}},
                detail: {"data": root},
                children: {
                    "data": [{**root, "id": "ses_child", "parentID": root["id"]}],
                    "cursor": {},
                },
                message: {
                    "data": [
                        {
                            "id": "msg_fixture",
                            "time": {"created": 2},
                            "type": "user",
                            "text": "synthetic" * 1200,
                        }
                    ],
                    "cursor": {"next": "fixture-page", "previous": None},
                },
                inbox: {
                    "data": [
                        {
                            "id": "msg_inbox",
                            "sessionID": root["id"],
                            "time": {"created": 2},
                            "type": "user",
                            "payload": {"text": "synthetic"},
                            "delivery": "pending",
                        }
                    ],
                },
            }
            replies = {path: json_reply(body) for path, body in bodies.items()}
            backend.session_replies.update(
                {line(path): ("application/json", raw) for path, raw in replies.items()}
            )
            backend.session_replies[line(mount)] = ("text/html", entry_reply)

            def read(
                path, *, site=pair.native, method=b"GET", headers=(cookie_header,)
            ):
                return self.read_reply(site, wire(site, method, path, headers=headers))

            before = len(backend.requests)
            nonce = self.mount_challenge(pair, cookie)
            self.assertEqual(self.mount_confirm(pair, cookie, nonce, path=b"/"), b"")
            self.assertEqual(
                self.mount_confirm(
                    pair, cookie, nonce, path=mount.replace(session, b"ses_other")
                ),
                b"",
            )
            self.assertEqual(
                self.mount_confirm(pair, cookie, nonce, path=mount), entry_reply
            )
            self.assertEqual(read(project), replies[project])  # Pre-SSE bootstrap read.
            self.assertEqual(read(detail), b"")
            self.assertEqual(
                [start for start, _ in backend.requests[before:]],
                list(map(line, (info, detail, mount, info, project))),
            )

            with socket.create_connection(pair.native.address, timeout=5) as peer:
                peer.sendall(
                    wire(pair.native, b"GET", b"/api/event", headers=(cookie_header,))
                )
                with peer.makefile("rb") as event:
                    self.assertEqual(event.read(len(_EVENT_REPLY)), _EVENT_REPLY)
                    start = len(backend.requests)
                    self.assertEqual(read(detail, site=pair.manager), b"")
                    self.assertEqual(
                        read(detail, headers=(cookie_header[:-1] + b"z",)), b""
                    )
                    self.assertEqual(read(detail, method=b"POST"), b"")
                    self.assertEqual(read(mount), b"")
                    self.assertEqual(read(detail.replace(session, b"ses_child")), b"")
                    self.assertEqual(read(message + b"&cursor=fixture-page"), b"")
                    self.assertEqual(read(location + b"%2Foutside"), b"")
                    self.assertEqual(
                        read(
                            location,
                            headers=(cookie_header, b"X-OpenCode-Directory: /outside"),
                        ),
                        b"",
                    )
                    self.assertEqual(
                        read(message.replace(b"limit=40", b"limit=20")), b""
                    )
                    self.assertEqual(len(backend.requests), start)

                    batch = (
                        active,
                        project,
                        location,
                        vcs,
                        detail,
                        children,
                        message,
                        inbox,
                    )
                    for target in batch:
                        with self.subTest(path=target):
                            self.assertEqual(read(target), replies[target])

                    backend.session_replies[line(location)] = (
                        "application/json",
                        json_reply({**bodies[location], "directory": "/outside"}),
                    )
                    self.assertEqual(read(location), b"")  # Cross-directory response.
                    self.assertEqual(read(location), b"")  # Second use was consumed.
                    self.assertEqual(read(message), b"")
                    self.assertFalse(backend.event_closed.is_set())
                    verified = []
                    for path in (*batch, location):
                        verified.extend(
                            (info, detail, path, detail)
                            if path in (active, children, message, inbox)
                            else (info, path)
                        )
                    self.assertEqual(
                        [start for start, _ in backend.requests[start:]],
                        list(map(line, verified)),
                    )
            self.assertTrue(backend.event_closed.wait(3))
            for _, sent in backend.requests[before:]:
                self.assertEqual(sent["Cookie"], cookie)
                self.assertEqual(sent["Host"], pair.native.authority)
                self.assertEqual(sent["Origin"], pair.native.origin)
                self.assertNotIn("Authorization", sent)
            self.assertIsNone(backend.error)
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_stock_text_send_counts_original_route_and_never_replays(self):
        session = "ses_synthetic_root"
        detail = b"/api/session/" + session.encode("ascii")
        target = detail + b"/prompt"
        with ExitStack() as stack:
            entry = _ENTRY.ljust(9401, b" ")
            entry_reply = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                b"Content-Length: 9401\r\nConnection: close\r\nCache-Control: no-cache\r\n"
                b"X-Content-Type-Options: nosniff\r\nContent-Security-Policy: "
                + pair_transport._ENTRY_CSP.encode("ascii")
                + b"\r\n\r\n"
                + entry
            )
            stack.enter_context(
                patch.object(pair_transport, "_ENTRY_SHA256", sha256(entry).hexdigest())
            )
            state, _, pair, _ = self.postpair(
                stack,
                before_mount=True,
                stock_mount=True,
                stock_events=True,
                stock_session=session,
                stock_send=True,
            )
            backend = self.postpair_backend
            backend.concurrent_events = True
            cookie = native._cookie_name(pair.native.authority) + "=" + _COOKIE
            cookie_header = b"Cookie: " + cookie.encode("ascii")
            server_key = base64.urlsafe_b64encode(pair.native.origin.encode()).rstrip(
                b"="
            )
            mount = b"/server/" + server_key + b"/session/" + session.encode("ascii")
            root = {
                "id": session,
                "projectID": "global",
                "location": {"directory": backend.directory},
                "time": {"created": 1, "updated": 2},
                "agent": "build",
                "model": {
                    "id": "fixture/model",
                    "providerID": "fixture",
                    "variant": "high",
                },
            }
            detail_line = f"GET {detail.decode('ascii')} HTTP/1.1"
            backend.session_replies[detail_line] = (
                "application/json",
                json_reply({"data": root}),
            )
            backend.session_replies[f"GET {mount.decode('ascii')} HTTP/1.1"] = (
                "text/html",
                entry_reply,
            )

            def body(number, *, delivery="steer"):
                return {
                    "id": f"msg_019abc00000{number}Abcdef12345678",
                    "text": "synthetic \u03bb\ntext",
                    "files": [],
                    "agents": [],
                    "skills": [],
                    "metadata": {
                        "displayText": "synthetic \u03bb\ntext",
                        "comments": [],
                        "attachments": [],
                        "agent": "build",
                        "model": {
                            "modelID": "fixture/model",
                            "providerID": "fixture",
                            "variant": "high",
                        },
                    },
                    "delivery": delivery,
                }

            def encode(value):
                return json.dumps(
                    value, ensure_ascii=False, separators=(",", ":")
                ).encode()

            def post(
                value,
                *,
                site=pair.native,
                path=target,
                origin=True,
                cookie=cookie_header,
                extra=(),
                suffix=b"",
            ):
                raw = value if type(value) is bytes else encode(value)
                return self.read_reply(
                    site,
                    wire(
                        site,
                        b"POST",
                        path,
                        origin=site.origin if origin else None,
                        headers=(
                            cookie,
                            b"Content-Type: application/json",
                            f"Content-Length: {len(raw)}".encode("ascii"),
                            *extra,
                        ),
                    )
                    + raw
                    + suffix,
                )

            def ack(value, session_id=session):
                return json_reply(
                    {
                        "data": {
                            "id": value["id"],
                            "sessionID": session_id,
                            "type": "user",
                            "time": {"created": 9},
                            "payload": {
                                "text": value["text"],
                                "metadata": value["metadata"],
                            },
                            "delivery": value["delivery"],
                        }
                    }
                )

            dispatched = []

            def prompt_handler(start, headers, raw):
                if (
                    start != f"POST {target.decode('ascii')} HTTP/1.1"
                    or headers.get("Authorization") is not None
                    or headers.get("Origin") != pair.native.origin
                    or headers.get("Host") != pair.native.authority
                    or headers.get("Cookie") != cookie
                    or headers.get("Accept") != "application/json"
                ):
                    raise ValueError("Unexpected synthetic prompt route or authority.")
                dispatched.append(raw)
                return ack(
                    json.loads(raw), session if len(dispatched) < 3 else "ses_wrong"
                )

            backend.prompt_handler = prompt_handler
            self.assertEqual(post(body(1)), b"")
            nonce = self.mount_challenge(pair, cookie)
            self.assertEqual(
                self.mount_confirm(pair, cookie, nonce, path=mount), entry_reply
            )
            self.assertEqual(
                post(body(1)), b""
            )  # Must first see the checked connected event.
            with socket.create_connection(pair.native.address, timeout=5) as peer:
                peer.sendall(
                    wire(pair.native, b"GET", b"/api/event", headers=(cookie_header,))
                )
                with peer.makefile("rb") as event:
                    self.assertEqual(event.read(len(_EVENT_REPLY)), _EVENT_REPLY)
                    initial = len(backend.requests)
                    for value, kwargs in (
                        (body(1), {"site": pair.manager}),
                        (body(1), {"path": target + b"?resume=true"}),
                        (
                            body(1),
                            {
                                "path": target.replace(
                                    b"ses_synthetic_root", b"ses_other"
                                )
                            },
                        ),
                        (body(1), {"origin": False}),
                        (body(1), {"cookie": cookie_header[:-1] + b"Y"}),
                        (body(1), {"extra": (b"X-OpenCode-Directory: /other",)}),
                        (body(1), {"suffix": b"x"}),
                        ({**body(1), "files": [{"uri": "file:///synthetic"}]}, {}),
                        ({**body(1), "resume": True}, {}),
                        ({**body(1), "metadata": {"sessionID": "ses_other"}}, {}),
                        (
                            encode(body(1)).replace(
                                b'"files":[]', b'"files":[],"files":[]'
                            ),
                            {},
                        ),
                    ):
                        self.assertEqual(post(value, **kwargs), b"")
                    self.assertEqual(len(backend.requests), initial)
                    first, queued = body(1), body(2, delivery="queue")
                    self.assertEqual(post(first), ack(first))
                    self.assertEqual(post(first), stock_send.USED)
                    self.assertEqual(post(queued), ack(queued))
                    self.assertEqual(dispatched, [encode(first), encode(queued)])

                    reverted = {"data": {**root, "revert": {"messageID": first["id"]}}}
                    backend.session_replies[detail_line] = (
                        "application/json",
                        json_reply(reverted),
                    )
                    self.assertEqual(post(body(3)), stock_send.REFUSED)
                    backend.session_replies[detail_line] = (
                        "application/json",
                        json_reply({"data": root}),
                    )
                    self.assertEqual(post(body(3)), stock_send.USED)
                    self.assertEqual(post(body(4)), stock_send.UNCONFIRMED)
                    self.assertEqual(
                        post(body(4)), stock_send.UNCONFIRMED
                    )  # Stock retry.
                    self.assertEqual(
                        post(body(5)), stock_send.UNCONFIRMED
                    )  # New ID cannot bypass.
                    self.assertEqual(
                        dispatched, [encode(first), encode(queued), encode(body(4))]
                    )
                    self.assertEqual(
                        [start for start, _ in backend.requests[initial:]],
                        [
                            line
                            for writes in (True, True, False, True)
                            for line in (
                                "GET /api/info HTTP/1.1",
                                detail_line,
                                *(
                                    (f"POST {target.decode('ascii')} HTTP/1.1",)
                                    if writes
                                    else ()
                                ),
                            )
                        ],
                    )
            self.assertTrue(backend.event_closed.wait(3))
            self.assertIsNone(backend.error)
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_stock_mount_admits_exact_startup_reads_without_query_expansion(self):
        with ExitStack() as stack:
            state, _, pair, _ = self.postpair(
                stack, before_mount=True, stock_mount=True
            )
            backend = self.postpair_backend
            cookie = native._cookie_name(pair.native.authority) + "=" + _COOKIE
            original_response = state._response
            cookie_header = (b"Cookie: " + cookie.encode("ascii"),)
            before = len(backend.requests)
            nonce = self.mount_challenge(pair, cookie)
            self.assertEqual(
                self.mount_confirm(pair, cookie, nonce), b""
            )  # Not the old 204 path.
            self.assertEqual(
                self.read_reply(
                    pair.native, wire(pair.native, b"GET", b"/", headers=cookie_header)
                ),
                b"",
            )
            self.assertEqual(len(backend.requests), before)
            self.assertEqual(
                self.mount_confirm(pair, cookie, nonce, path=b"/"), _ENTRY_REPLY
            )
            entry = state.take_before_mount()
            self.assertIs(type(entry), possession.BeforeMountAssociation)
            self.assertIs(entry.response, original_response)
            queried = wire(
                pair.native,
                b"GET",
                b"/api/location?location%5Bdirectory%5D=%2F",
                headers=cookie_header,
            )
            self.assertEqual(self.read_reply(pair.native, queried), b"")
            for path in (b"/api/info", b"/api/location", b"/api/project"):
                request = wire(pair.native, b"GET", path, headers=cookie_header)
                received = self.read_reply(pair.native, request)
                self.assertTrue(received.startswith(b"HTTP/1.1 200 OK\r\n"))
                self.assertEqual(received, backend.last_reply)
                self.assertEqual(self.read_reply(pair.native, request), b"")
            self.assertEqual(
                self.read_reply(
                    pair.native,
                    wire(
                        pair.native,
                        b"GET",
                        b"/fixture-module.js",
                        headers=cookie_header,
                    ),
                ),
                b"",
            )
            self.assertEqual(self.mount_confirm(pair, cookie, nonce, path=b"/"), b"")
            self.assertEqual(
                [start for start, _ in backend.requests[before:]],
                [
                    "GET /api/info HTTP/1.1",
                    "GET / HTTP/1.1",
                    "GET /api/info HTTP/1.1",
                    "GET /api/info HTTP/1.1",
                    "GET /api/location HTTP/1.1",
                    "GET /api/info HTTP/1.1",
                    "GET /api/project HTTP/1.1",
                ],
            )
            for _, headers in backend.requests[before:]:
                self.assertEqual(headers["Host"], pair.native.authority)
                self.assertEqual(headers["Origin"], pair.native.origin)
                self.assertEqual(headers["Cookie"], cookie)
                self.assertNotIn("Authorization", headers)
            self.assertIsNone(state.take_document())
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_exact_241_stock_entry_admits_manifest_assets_only(self):
        folder = os.environ.get("OC_BOX_STOCK_ASSET_FIXTURE")
        if not folder:
            self.skipTest("Requires offline extraction of the pinned 2.4.1 assets.")
        root = Path(folder)
        with (root / "index.html").open("rb") as stream:
            entry = stream.read(9402)
        wrong = b"/sw.js"  # A real embedded file, not a canonical local stock asset.
        self.assertIsNone(ingress._stock_asset_spec(wrong, None))

        def raw(body, mime, cache, csp, *, vary=None):
            return (
                f"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\n"
                f"Content-Length: {len(body)}\r\nCache-Control: {cache}\r\n"
                f"Content-Security-Policy: {csp}\r\nX-Content-Type-Options: nosniff\r\n"
                + (f"Vary: {vary}\r\n" if vary else "")
                + "Connection: close\r\n\r\n"
            ).encode("ascii") + body

        entry_reply = raw(
            entry, "text/html; charset=utf-8", "no-cache", pair_transport._ENTRY_CSP
        )
        assets = {}
        for path, mime in (
            (b"/_assets/menu-scroll-DvCj7oVt.css", "text/css"),
            (b"/_assets/index-CZjWBClF.js", "text/javascript"),
        ):
            self.assertIn(path, entry)
            size, _ = ingress._stock_asset_spec(path, None)
            with (root / Path(path.decode("ascii")).name).open("rb") as stream:
                body = stream.read(size + 1)
            assets["GET " + path.decode("ascii") + " HTTP/1.1"] = (
                mime,
                raw(
                    body,
                    mime + "; charset=utf-8",
                    "public, max-age=31536000, immutable",
                    pair_transport._ASSET_CSP,
                    vary="accept-encoding",
                ),
            )
        with ExitStack() as stack:
            backend, transport, pair, _, _ = self.pair(
                stack, entry=entry_reply, assets=assets
            )
            state, pairing = self.exchange(
                stack,
                transport,
                pair,
                document=lambda *_, **kw: None,
                before_mount=True,
                stock_mount=True,
            )
            self.assertEqual(pairing, backend.raw)
            cookie = native._cookie_name(pair.native.authority) + "=" + _COOKIE
            nonce = self.mount_challenge(pair, cookie)
            self.assertEqual(
                self.mount_confirm(pair, cookie, nonce, path=b"/"), entry_reply
            )
            before = len(backend.requests)
            headers = (b"Cookie: " + cookie.encode("ascii"),)
            self.assertEqual(
                self.read_reply(
                    pair.native, wire(pair.native, b"GET", wrong, headers=headers)
                ),
                b"",
            )
            self.assertEqual(len(backend.requests), before)
            for line, (_, reply) in assets.items():
                path = line.split()[1].encode("ascii")
                self.assertEqual(
                    self.read_reply(
                        pair.native,
                        wire(pair.native, b"GET", path, headers=headers),
                        limit=len(reply) + 1,
                    ),
                    reply,
                )
            self.assertEqual(
                [line for line, _ in backend.requests[before:]], list(assets)
            )
            for _, sent in backend.requests[before:]:
                self.assertEqual(sent["Cookie"], cookie)
                self.assertEqual(sent["Host"], pair.native.authority)
                self.assertEqual(sent["Origin"], pair.native.origin)
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_exact_241_selected_session_preload_batch(self):
        folder = os.environ.get("OC_BOX_STOCK_SESSION_ASSET_FIXTURE")
        if not folder:
            self.skipTest("Requires offline extraction of the pinned session preloads.")
        root = Path(folder)
        paths = ingress.SESSION_ASSETS
        self.assertEqual(len(paths), 42)
        self.assertTrue(paths.keys().isdisjoint(ingress.ASSETS))

        def line(path):
            return f"GET {path.decode('ascii')} HTTP/1.1"

        def reply(body, mime, *, asset):
            cache = "public, max-age=31536000, immutable" if asset else "no-cache"
            csp = pair_transport._ASSET_CSP if asset else pair_transport._ENTRY_CSP
            return (
                f"HTTP/1.1 200 OK\r\nContent-Type: {mime}; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\nCache-Control: {cache}\r\n"
                f"Content-Security-Policy: {csp}\r\nX-Content-Type-Options: nosniff\r\n"
                + ("Vary: accept-encoding\r\n" if asset else "")
                + "Connection: close\r\n\r\n"
            ).encode("ascii") + body

        with (root / "index.html").open("rb") as stream:
            entry = reply(stream.read(9402), "text/html", asset=False)
        assets = {}
        for path, (size, digest) in paths.items():
            with (root / Path(path.decode("ascii")).name).open("rb") as stream:
                body = stream.read(size + 1)
            self.assertEqual(
                (len(body), sha256(body).hexdigest()), (size, digest), path
            )
            mime = "text/javascript" if path.endswith(b".js") else "text/css"
            assets[line(path)] = (mime, reply(body, mime, asset=True))

        session = "ses_synthetic_preload"
        route = b"/_assets/route-C828EcrQ.js"
        corrupt = b"/_assets/route-D7dCvaQW.css"
        for selected in (None, session):
            with self.subTest(selected=selected is not None), ExitStack() as stack:
                state, _, pair, _ = self.postpair(
                    stack,
                    before_mount=True,
                    stock_mount=True,
                    stock_events=True,
                    stock_session=selected,
                )
                backend = self.postpair_backend
                backend.entry = entry
                backend.assets = dict(assets)
                cookie = native._cookie_name(pair.native.authority) + "=" + _COOKIE
                cookie_header = b"Cookie: " + cookie.encode("ascii")

                def read(
                    path, *, site=pair.native, headers=(cookie_header,), limit=1024
                ):
                    return self.read_reply(
                        site, wire(site, b"GET", path, headers=headers), limit=limit
                    )

                mount = b"/"
                if selected is not None:
                    sid = selected.encode("ascii")
                    key = base64.urlsafe_b64encode(pair.native.origin.encode()).rstrip(
                        b"="
                    )
                    mount = b"/server/" + key + b"/session/" + sid
                    backend.session_replies[line(mount)] = ("text/html", entry)
                    backend.session_replies[line(b"/api/session/" + sid)] = (
                        "application/json",
                        json_reply(
                            {
                                "data": {
                                    "id": selected,
                                    "projectID": "global",
                                    "location": {"directory": backend.directory},
                                    "time": {"created": 1, "updated": 2},
                                }
                            }
                        ),
                    )
                    before = len(backend.requests)
                    self.assertEqual(read(route), b"")
                    self.assertEqual(len(backend.requests), before)

                nonce = self.mount_challenge(pair, cookie)
                self.assertEqual(
                    self.mount_confirm(pair, cookie, nonce, path=mount), entry
                )
                before = len(backend.requests)
                if selected is None:
                    self.assertEqual(read(route), b"")
                    self.assertEqual(len(backend.requests), before)
                else:
                    self.assertEqual(read(route, site=pair.manager), b"")
                    self.assertEqual(
                        read(route, headers=(cookie_header[:-1] + b"z",)), b""
                    )
                    self.assertEqual(
                        read(route, headers=(cookie_header, b"Range: bytes=0-9")), b""
                    )
                    self.assertEqual(read(route + b"?v=1"), b"")
                    self.assertEqual(read(b"/_assets/route-Dr64dG8A.js"), b"")
                    self.assertEqual(len(backend.requests), before)

                    # Traverse the whole graph before SSE; one same-size
                    # native substitution must be withheld and may not retry.
                    mime, raw = assets[line(corrupt)]
                    backend.assets[line(corrupt)] = (
                        mime,
                        raw[:-1] + bytes([raw[-1] ^ 1]),
                    )
                    for target in paths:
                        with self.subTest(path=target):
                            raw = assets[line(target)][1]
                            self.assertEqual(
                                read(target, limit=len(raw) + 1),
                                b"" if target == corrupt else raw,
                            )
                    backend.assets[line(corrupt)] = assets[line(corrupt)]
                    self.assertEqual(read(corrupt), b"")
                    self.assertEqual(read(route), b"")
                    self.assertEqual(
                        [start for start, _ in backend.requests[before:]], list(assets)
                    )
                    for _, headers in backend.requests[before:]:
                        self.assertEqual(headers["Cookie"], cookie)
                        self.assertEqual(headers["Origin"], pair.native.origin)
                        self.assertEqual(headers["Host"], pair.native.authority)
                        self.assertNotIn("Authorization", headers)
                self.assertIsNone(backend.error)
                self.assertIs(
                    state.coordinator.drain_review().verdict, DrainReview.VERIFIED
                )

    def test_before_mount_confirms_original_cookie_and_opening_on_counted_worker(self):
        with ExitStack() as stack:
            state, transport, pair, seen = self.postpair(stack, before_mount=True)
            backend = self.postpair_backend
            issued = native._parse_cookie(
                native._reply(backend.raw), pair.native.authority
            )
            cookie = native._cookie_name(pair.native.authority) + "=" + issued
            original_response = state._response
            before = len(backend.requests)
            self.assertIsNone(state.take_before_mount())
            self.assertEqual(
                self.send(
                    pair.native,
                    ingress.MOUNT_CHALLENGE_PATH,
                    (b"slot", self.enrolled_slot),
                    cookie=cookie[:-1] + "z",
                ),
                b"",
            )
            nonce = self.mount_challenge(pair, cookie)
            self.assertEqual(len(backend.requests), before)
            self.assertEqual(
                self.mount_confirm(pair, cookie, nonce),
                b"HTTP/1.1 204 No Content\r\n"
                b"Cache-Control: no-store\r\nConnection: close\r\n\r\n",
            )
            self.assertEqual(len(backend.requests), before + 1)
            request_line, headers = backend.requests[-1]
            self.assertEqual(request_line, "GET /api/info HTTP/1.1")
            self.assertEqual(headers["Cookie"], cookie)
            self.assertEqual(headers["Host"], pair.native.authority)
            self.assertEqual(headers["Origin"], pair.native.origin)
            self.assertNotIn("Authorization", headers)
            # The successful 204 must not open a stock GET. A navigation
            # from the bootstrap and a copied-cookie client can send exactly
            # these same bytes on separate sockets; neither reaches native.
            root = self.native_return_wire(pair, cookie=cookie)
            self.send_return(pair.native, root)
            self.send_return(pair.native, root)
            self.assertEqual(len(backend.requests), before + 1)
            result = state.take_before_mount()
            self.assertIs(type(result), possession.BeforeMountAssociation)
            self.assertIs(result.response, original_response)
            self.assertIs(result.pairing, transport._checked_pairing)
            self.assertIsNot(result.exchange, original_response.exchange)
            self.assertIsNone(state.take_before_mount())
            self.assertIsNone(state.take_native_observation())
            self.challenge(pair, seen)  # Independent manager document prerequisite.
            self.assertIsNone(state.take_document())
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_before_mount_cookie_alone_cannot_confirm_or_retry(self):
        with ExitStack() as stack:
            state, _, pair, _ = self.postpair(stack, before_mount=True)
            backend = self.postpair_backend
            issued = native._parse_cookie(
                native._reply(backend.raw), pair.native.authority
            )
            cookie = native._cookie_name(pair.native.authority) + "=" + issued
            before = len(backend.requests)
            nonce = self.mount_challenge(pair, cookie)
            self.assertEqual(self.mount_confirm(pair, cookie, nonce, b"x" * 32), b"")
            self.assertEqual(self.mount_confirm(pair, cookie, nonce), b"")
            self.assertEqual(len(backend.requests), before)
            self.assertIsNone(state.take_before_mount())

    def manager_read_launch(
        self,
        stack,
        handler=None,
        *,
        stock_mount=False,
        manager_status=False,
        manager_settings=False,
    ):
        state, _, pair, seen = self.postpair(
            stack,
            before_mount=True,
            stock_mount=stock_mount,
            manager_read=handler,
            manager_status=manager_status,
            manager_settings=manager_settings,
        )
        cookie = native._cookie_name(pair.native.authority) + "=" + _COOKIE
        nonce = self.mount_challenge(pair, cookie)
        if stock_mount:
            self.assertEqual(
                self.mount_confirm(pair, cookie, nonce, path=b"/"), _ENTRY_REPLY
            )
        else:
            self.assertIn(b"204 No Content", self.mount_confirm(pair, cookie, nonce))
        challenge = self.challenge(pair, seen)
        self.proof(pair, challenge)
        return state, pair, cookie

    def test_settings_proposal_requires_distinct_continuation_and_revokes_during_review(
        self,
    ):
        with ExitStack() as stack:
            state, pair, _ = self.manager_read_launch(
                stack, stock_mount=True, manager_status=True, manager_settings=True
            )
            grant = state.approve_manager_reads(
                frozenset({access.Capability.STATUS}),
                confirm_local=lambda review, **_: review,
            )
            self.assertIsNotNone(grant)
            self.assertEqual(
                self.send(pair.manager, ingress.SETTINGS_CHALLENGE_PATH), b""
            )
            broker = state.arm_manager_settings(grant)
            self.assertIsNotNone(broker)

            def nonce(raw):
                head, sep, body = raw.partition(b"\r\n\r\n")
                self.assertTrue(sep)
                self.assertIn(b"Cache-Control: no-store", head)
                self.assertEqual(len(body), 43)
                return base64.urlsafe_b64decode(body + b"=")

            def challenge():
                return nonce(self.send(pair.manager, ingress.SETTINGS_CHALLENGE_PATH))

            choices = b"01---"
            token = hmac.digest(
                b"k" * 32,
                b"oc-box/studio-manager/settings-key/v1\0" + self.enrolled_slot,
                "sha256",
            )

            def signed(stage, challenge):
                return hmac.digest(
                    token,
                    b"oc-box/studio-manager/settings-"
                    + stage
                    + b"/v1\0"
                    + choices
                    + b"\0"
                    + challenge,
                    "sha256",
                )

            def send(path, challenge, proof, *, word=choices):
                return self.read_reply(
                    pair.manager,
                    wire(
                        pair.manager,
                        b"POST",
                        path,
                        origin=pair.manager.origin,
                        body=b"choices="
                        + word
                        + b"&"
                        + form((b"challenge", challenge), (b"proof", proof)),
                    ),
                )

            first = challenge()
            read_key = hmac.digest(
                b"k" * 32,
                b"oc-box/studio-manager/read-key/v1\0" + self.enrolled_slot,
                "sha256",
            )
            read_proof = hmac.digest(
                read_key,
                b"oc-box/studio-manager/read-proof/v1\0status\0" + first,
                "sha256",
            )
            self.assertEqual(
                send(ingress.SETTINGS_PROPOSE_PATH, first, read_proof), b""
            )
            self.assertEqual(
                send(ingress.SETTINGS_PROPOSE_PATH, first, signed(b"propose", first)),
                b"",
            )

            first = challenge()
            self.assertEqual(
                send(
                    ingress.SETTINGS_PROPOSE_PATH,
                    first,
                    signed(b"propose", first),
                    word=b"012--",
                ),
                b"",
            )
            follow = nonce(
                send(ingress.SETTINGS_PROPOSE_PATH, first, signed(b"propose", first))
            )
            approval = Mock()
            self.assertIsNone(broker.review_local(confirm_local=approval))
            approval.assert_not_called()
            # Wait for the real, exact continuation worker's retirement hook,
            # not a poll or successful response as a substitute for retirement.
            finished = Event()
            registry = state.coordinator._workers
            on_retirement = registry.on_retirement

            def notify(use, retire):
                def complete(verified):
                    result = retire(verified)
                    finished.set()
                    return result

                return on_retirement(use, complete)

            with patch.object(registry, "on_retirement", side_effect=notify):
                self.assertIn(
                    b"204 No Content",
                    send(
                        ingress.SETTINGS_CONTINUE_PATH,
                        follow,
                        signed(b"continue", follow),
                    ),
                )
                self.assertTrue(finished.wait(2))
            self.assertEqual(
                send(
                    ingress.SETTINGS_CONTINUE_PATH, follow, signed(b"continue", follow)
                ),
                b"",
            )

            def revoke_during_review(review, *, deadline, cancelled):
                self.assertFalse(cancelled())
                self.assertEqual(review.workspace, self.data["id"])
                self.assertEqual(
                    review.changes,
                    (
                        ("host_drop", None, False),
                        ("host_clipboard", None, True),
                    ),
                )
                state.revoke_manager_reads()
                self.assertTrue(cancelled())
                return review

            result = broker.review_local(confirm_local=revoke_during_review)
            self.assertEqual(result.state, operations.State.CANCELLED)
            self.assertFalse(self.path.with_name(preferences.FILE_NAME).exists())
            self.assertFalse(self.path.with_name(preferences.LOCK_NAME).exists())

    def manager_read_challenge(self, pair, operation):
        raw = self.send(pair.manager, ingress.READ_CHALLENGE_PREFIX + operation)
        head, sep, body = raw.partition(b"\r\n\r\n")
        self.assertTrue(sep)
        self.assertIn(b"Cache-Control: no-store", head)
        self.assertNotIn(b"Set-Cookie", head)
        self.assertEqual(len(body), 43)
        return base64.urlsafe_b64decode(body + b"=")

    def manager_read_proof(self, pair, operation, nonce, *, key=b"k" * 32):
        self.assertEqual(self.manager_read_reply(pair, operation, nonce, key=key), b"")

    def manager_read_reply(self, pair, operation, nonce, *, key=b"k" * 32):
        # Independently spell the two browser HMAC inputs.
        derived = hmac.digest(
            key, b"oc-box/studio-manager/read-key/v1\0" + self.enrolled_slot, "sha256"
        )
        proof = hmac.digest(
            derived,
            b"oc-box/studio-manager/read-proof/v1\0" + operation + b"\0" + nonce,
            "sha256",
        )
        return self.send(
            pair.manager,
            ingress.READ_PROOF_PREFIX + operation,
            (b"challenge", nonce),
            (b"proof", proof),
        )

    def status_probes(self, stack, state):
        proof = state._owner
        container = proof._identity.container_id
        original_inspect, calls = self.podman.side_effect, []

        def podman(*args, **options):
            if args[0] == "container":
                self.assertEqual(args, ("container", "inspect", container))
                return original_inspect(*args, **options)
            self.assertEqual(
                args,
                (
                    "stats",
                    "--no-stream",
                    "--no-reset",
                    "--no-trunc",
                    "--format",
                    "{{json .ContainerStats}}",
                    container,
                ),
            )
            self.assertIs(options["env"], proof._engine_env)
            self.assertIs(options["private"], True)
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            self.assertEqual(options["stderr"], subprocess.DEVNULL)
            self.assertLessEqual(options["timeout"], 5)
            calls.append(args)
            options["stdout"].write(
                json.dumps(
                    {
                        "ContainerID": container,
                        "CPU": 7.25,
                        "MemUsage": 32768,
                        "Command": "/fixture/private-argv",
                    }
                ).encode()
            )
            return subprocess.CompletedProcess(args, 0)

        stack.callback(setattr, self.podman, "side_effect", original_inspect)
        self.podman.side_effect = podman
        return calls

    def test_manager_status_returns_only_the_original_projected_read(self):
        with ExitStack() as stack:
            state, pair, cookie = self.manager_read_launch(
                stack, stock_mount=True, manager_status=True
            )
            backend_calls = self.status_probes(stack, state)
            native_count = len(self.postpair_backend.requests)
            registry = stack.enter_context(
                patch.object(
                    reads.tui_storage,
                    "read_workspace_action",
                    wraps=reads.tui_storage.read_workspace_action,
                )
            )
            filesystem = stack.enter_context(
                patch.object(reads.status_report, "filesystem_usage")
            )
            challenge_path = ingress.READ_CHALLENGE_PREFIX + b"status"
            self.assertEqual(self.send(pair.manager, challenge_path), b"")
            self.manager_read_proof(pair, b"status", b"x" * 32)
            confirm = Mock(side_effect=lambda review, **_: review)
            self.assertIsNone(
                state.approve_manager_reads(
                    frozenset({access.Capability.STATUS, access.Capability.STORAGE}),
                    confirm_local=confirm,
                )
            )
            confirm.assert_not_called()
            grant = state.approve_manager_reads(
                frozenset({access.Capability.STATUS}), confirm_local=confirm
            )
            self.assertIsNotNone(grant)
            self.assertEqual(self.send(pair.native, challenge_path, cookie=cookie), b"")
            self.assertEqual(
                self.send(pair.manager, challenge_path, cookie=cookie), b""
            )
            nonce = self.manager_read_challenge(pair, b"status")
            registry.assert_not_called()
            self.assertEqual(backend_calls, [])
            raw = self.manager_read_reply(pair, b"status", nonce)
            head, sep, body = raw.partition(b"\r\n\r\n")
            self.assertTrue(sep)
            self.assertEqual(
                head.split(b"\r\n"),
                [
                    b"HTTP/1.1 200 OK",
                    b"Content-Type: application/json",
                    b"Cache-Control: no-store",
                    b"X-Content-Type-Options: nosniff",
                    f"Content-Length: {len(body)}".encode(),
                    b"Connection: close",
                ],
            )
            self.assertLessEqual(len(body), ingress._STATUS_LIMIT)
            status = json.loads(body)
            self.assertEqual(status["state"], "running")
            self.assertEqual(status["project_status"], "present")
            self.assertEqual(status["metrics"]["cpu_percent"], 7.25)
            self.assertEqual(status["metrics"]["memory_bytes"], 32768)
            self.assertEqual(
                set(status),
                {
                    "sampled_at",
                    "state",
                    "project_status",
                    "health",
                    "restore_incomplete",
                    "uptime_seconds",
                    "exit_code",
                    "oom_killed",
                    "restarts",
                    "metrics",
                    "effective_limits",
                },
            )
            for private in (
                self.data["project"],
                self.data["id"],
                grant.scope.container_id,
                _COOKIE,
                "/fixture/private-argv",
            ):
                self.assertNotIn(private.encode(), raw)
            self.manager_read_proof(pair, b"status", nonce)
            self.assertEqual(len(backend_calls), 1)
            self.assertTrue(
                all(call.args[1] == self.data["id"] for call in registry.call_args_list)
            )
            filesystem.assert_not_called()
            self.assertEqual(len(self.postpair_backend.requests), native_count)
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_manager_status_rechecks_owner_after_projection_before_release(self):
        with ExitStack() as stack:
            state, pair, _ = self.manager_read_launch(
                stack, stock_mount=True, manager_status=True
            )
            backend_calls = self.status_probes(stack, state)
            self.assertIsNotNone(
                state.approve_manager_reads(
                    frozenset({access.Capability.STATUS}),
                    confirm_local=lambda review, **_: review,
                )
            )
            nonce = self.manager_read_challenge(pair, b"status")
            project = reads.web_manager_data.project_status

            def lose_owner(*args, **kwargs):
                result = project(*args, **kwargs)
                workspace_control.request_stop(self.path)
                return result

            with patch.object(
                reads.web_manager_data, "project_status", side_effect=lose_owner
            ) as projection:
                self.assertEqual(self.manager_read_reply(pair, b"status", nonce), b"")
            projection.assert_called_once()
            self.assertEqual(len(backend_calls), 1)
            self.assertTrue(state.coordinator._fenced.is_set())
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_manager_read_requires_exact_launch_local_review_and_operation_proof(self):
        admitted, reviewed = [], []

        def handler(grant, query, *, deadline, current):
            admitted.append((grant, query, current(), deadline, current))

        capabilities = frozenset({access.Capability.STATUS})
        with ExitStack() as stack:
            state, pair, cookie = self.manager_read_launch(
                stack, handler, stock_mount=True
            )
            before = len(self.postpair_backend.requests)
            path = ingress.READ_CHALLENGE_PREFIX + b"status"
            self.assertEqual(self.send(pair.manager, path), b"")
            confirm = Mock()
            self.assertIsNone(
                Context().run(
                    state.approve_manager_reads, capabilities, confirm_local=confirm
                )
            )
            self.assertIsNone(
                state.approve_manager_reads(
                    frozenset({access.Capability.SESSION_DELETE}), confirm_local=confirm
                )
            )
            confirm.assert_not_called()
            mount, document = state._mount_receipt, state._document

            def approve(review, *, deadline, cancelled):
                reviewed.append(review)
                self.assertEqual(review.project, self.data["project"])
                self.assertEqual(review.capabilities, capabilities)
                self.assertIn("not the native iframe", review.subject)
                self.assertFalse(cancelled())
                self.assertEqual(review.expires_at, deadline)
                self.assertEqual(self.send(pair.manager, path), b"")
                return review

            grant = state.approve_manager_reads(capabilities, confirm_local=approve)
            self.assertIsNotNone(grant)
            self.assertIs(grant.scope, reviewed[0].scope)
            self.assertIs(grant.scope.service, state.coordinator._listening._scope)
            self.assertIs(state._reads._launch.before_mount, mount)
            self.assertIs(state._reads._launch.document, document)
            self.assertIsNone(state.take_before_mount())
            self.assertIsNone(state.take_document())
            self.assertEqual(self.send(pair.native, path), b"")
            self.assertEqual(self.send(pair.manager, path, cookie=cookie), b"")
            native_info = wire(
                pair.native,
                b"GET",
                b"/api/info",
                headers=(b"Cookie: " + cookie.encode("ascii"),),
            )
            self.assertTrue(
                self.read_reply(pair.native, native_info).startswith(
                    b"HTTP/1.1 200 OK\r\n"
                )
            )
            self.assertEqual(self.read_reply(pair.native, native_info), b"")
            self.assertEqual(
                self.send(pair.manager, ingress.READ_CHALLENGE_PREFIX + b"storage"), b""
            )
            nonce = self.manager_read_challenge(pair, b"status")
            self.manager_read_proof(pair, b"status", nonce)
            self.manager_read_proof(pair, b"status", nonce)
            [(checked, query, current, deadline, expired_guard)] = admitted
            self.assertIs(checked, grant)
            self.assertEqual(query, reads.ReadQuery(reads.ReadKind.STATUS))
            self.assertTrue(current)
            self.assertLessEqual(deadline, grant.expires_at)
            self.assertFalse(expired_guard())  # Cannot reuse the retired worker.
            self.assertNotEqual(self.manager_read_challenge(pair, b"status"), nonce)
            self.assertEqual(len(self.postpair_backend.requests), before + 1)
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_manager_read_denial_or_lost_document_owner_role_never_rebinds(self):
        capabilities = frozenset({access.Capability.STATUS, access.Capability.STORAGE})
        for scenario in ("denial", "document", "operation", "owner", "role"):
            with self.subTest(scenario=scenario), ExitStack() as stack:
                handler = Mock()
                state, pair, _ = self.manager_read_launch(stack, handler)
                before = len(self.postpair_backend.requests)
                if scenario == "denial":
                    # A copy is not the independent foreground decision.
                    approve = Mock(side_effect=lambda review, **_: replace(review))
                    self.assertIsNone(
                        state.approve_manager_reads(capabilities, confirm_local=approve)
                    )
                    approve.assert_called_once()
                else:
                    self.assertIsNotNone(
                        state.approve_manager_reads(
                            capabilities, confirm_local=lambda review, **_: review
                        )
                    )
                    nonce = self.manager_read_challenge(pair, b"status")
                    if scenario == "role":
                        # Closing the OTHER original role also invalidates this grant.
                        pair.native._socket.close()
                    elif scenario == "owner":
                        workspace_control.request_stop(self.path)
                    elif scenario == "operation":
                        self.manager_read_proof(pair, b"storage", nonce)
                    else:
                        self.manager_read_proof(pair, b"status", nonce, key=b"x" * 32)
                    if scenario in ("owner", "role"):
                        try:
                            self.manager_read_proof(pair, b"status", nonce)
                        except (ConnectionRefusedError, ConnectionResetError):
                            pass  # The real registered listener can retire first.
                        self.assertIsNone(
                            state._reads.phase(
                                state.coordinator._listening, deadline=monotonic() + 1
                            )
                        )
                    if scenario in ("document", "operation"):
                        self.manager_read_proof(pair, b"status", nonce)
                        self.assertEqual(
                            self.send(
                                pair.manager, ingress.READ_CHALLENGE_PREFIX + b"status"
                            ),
                            b"",
                        )
                again = Mock()
                self.assertIsNone(
                    state.approve_manager_reads(capabilities, confirm_local=again)
                )
                again.assert_not_called()
                handler.assert_not_called()
                self.assertEqual(len(self.postpair_backend.requests), before)

    def challenge(self, pair, observed):
        self.assertEqual(
            self.send(
                pair.manager, ingress.DOCUMENT_PATH, (b"slot", self.enrolled_slot)
            ),
            b"",
        )
        (challenge,) = observed
        self.assertIs(type(challenge), possession.DocumentChallenge)
        self.assertEqual(len(challenge.nonce), 32)
        self.assertGreater(challenge.expires_at, monotonic())
        self.assertLessEqual(challenge.expires_at, monotonic() + 8)
        return challenge

    def proof(self, pair, challenge, *, key=b"k" * 32, old_domain=False):
        # Independent spelling of the browser's two fixed WebCrypto inputs.
        derived = hmac.digest(
            key,
            b"oc-box/studio-manager/document-key/v1\0" + self.enrolled_slot,
            "sha256",
        )
        transcript = (
            b"studio-tab-fixture/v1/pin\0"
            if old_domain
            else b"oc-box/studio-manager/document-proof/v1\0"
        )
        proof = hmac.digest(derived, transcript + challenge.nonce, "sha256")
        self.assertEqual(
            self.send(
                pair.manager,
                ingress.DOCUMENT_PATH,
                (b"challenge", challenge.nonce),
                (b"proof", proof),
            ),
            b"",
        )

    def test_exact_document_proof_and_local_write_do_not_satisfy_manager_join(self):
        with ExitStack() as stack:
            state, transport, pair, seen = self.postpair(stack)
            original_response = state._response
            self.assertIsNone(state.take_document())
            self.assertIsNone(
                state.take_response()
            )  # Opt-in uses only the document path.
            self.assertIsNone(state._key)  # Ordinary pin key was dropped.
            self.send(pair.native, ingress.DOCUMENT_PATH, (b"slot", self.enrolled_slot))
            self.send(pair.manager, ingress.DOCUMENT_PATH, (b"slot", b"x" * 32))
            self.assertEqual(seen, [])
            challenge = self.challenge(pair, seen)
            self.send(
                pair.manager, ingress.DOCUMENT_PATH, (b"slot", self.enrolled_slot)
            )
            self.assertEqual(seen, [challenge])
            self.proof(pair, challenge)
            self.proof(pair, challenge)  # No replay even before foreground consumption.
            self.assertIsNone(Context().run(state.take_document))
            document = state.take_document()
            self.assertIs(type(document), possession.DocumentPossession)
            self.assertIs(document.response, original_response)
            self.assertIs(document.pairing, transport._checked_pairing)
            self.assertIsNot(document.manager_exchange, original_response.exchange)
            self.assertIsNone(state._document_key)
            self.assertIsNone(state.take_document())

            identity = document.response.listening._scope
            common = (identity.workspace_id, identity.generation, identity.container_id)
            with self.assertRaises(access.ManagerAccessError):
                access.ManagerScope(*common, pair.native.origin, pair.manager.origin)
            # A literal-only scope is used solely to reach the independent
            # type refusal, not to construct a substitute browser grant.
            legacy = access.ManagerScope(
                *common, "http://127.0.0.1:8001", "http://127.0.0.2:8002"
            )
            verify, approve = Mock(), Mock()
            with self.assertRaises(access.ManagerAccessError):
                join.ManagerJoin(
                    legacy,
                    join.NativePairing(legacy, document.expires_at),
                    document,
                    capabilities=frozenset({access.Capability.STATUS}),
                    observe_owner=Mock(),
                    observe_browser=Mock(),
                    verify_pairing=verify,
                    confirm_local=approve,
                )
            verify.assert_not_called()
            approve.assert_not_called()

    def test_replaced_manager_key_or_old_transcript_spends_but_cannot_prove(self):
        for old_domain in (False, True):
            with self.subTest(old_domain=old_domain), ExitStack() as stack:
                state, _, pair, seen = self.postpair(stack)
                challenge = self.challenge(pair, seen)
                self.proof(
                    pair,
                    challenge,
                    key=b"k" * 32 if old_domain else b"x" * 32,
                    old_domain=old_domain,
                )
                self.assertIsNone(state.take_document())
                self.proof(pair, challenge)
                self.assertIsNone(state.take_document())
                self.assertIsNone(state._document_key)

    def test_local_write_absence_or_changed_frame_records_do_not_authorize_proof(self):
        with ExitStack() as stack:
            state, _, pair, seen = self.postpair(stack, wrong_pid=True)
            self.send(
                pair.manager, ingress.DOCUMENT_PATH, (b"slot", self.enrolled_slot)
            )
            self.assertEqual(seen, [])
            self.assertIsNone(state.take_document())
        for missing in (True, False):
            with self.subTest(missing=missing), ExitStack() as stack:
                state, transport, pair, seen = self.postpair(stack)
                challenge = self.challenge(pair, seen)
                original = transport._checked_pairing
                transport._checked_pairing = None if missing else replace(original)
                self.proof(pair, challenge)
                transport._checked_pairing = original
                self.proof(pair, challenge)
                self.assertIsNone(state.take_document())

    def test_deadline_closing_and_stop_prevent_document_receipt(self):
        for loss in ("deadline", "closing", "stop after proof", "copied witness"):
            with self.subTest(loss=loss), ExitStack() as stack:
                state, _, pair, seen = self.postpair(stack)
                challenge = self.challenge(pair, seen)
                if loss == "deadline":
                    with patch.object(
                        possession, "monotonic", return_value=challenge.expires_at
                    ):
                        self.proof(pair, challenge)
                        self.assertIsNone(state.take_document())
                elif loss == "closing":
                    state.close()
                    with self.assertRaises(ConnectionRefusedError):
                        self.proof(pair, challenge)
                else:
                    self.proof(pair, challenge)
                    self.assertIsNotNone(state._document)  # Not yet consumed.
                    if loss == "stop after proof":
                        workspace_control.request_stop(self.path)
                    else:
                        state._response = replace(state._response)
                self.assertIsNone(state.take_document())
                self.assertIsNone(state._document_key)

    def native_return_wire(self, pair, *, cookie=None, site=None):
        native_site = pair.native
        if cookie is None:
            issued = native._parse_cookie(
                native._reply(self.postpair_backend.raw), native_site.authority
            )
            cookie = native._cookie_name(native_site.authority) + "=" + issued
        return wire(
            native_site if site is None else site,
            b"GET",
            b"/",
            headers=(
                b"Cookie: " + cookie.encode("ascii"),
                b"Sec-Fetch-Dest: iframe",
                b"Sec-Fetch-Site: same-origin",
            ),
        )

    def send_return(self, site, raw):
        with socket.create_connection(site.address, timeout=5) as peer:
            peer.sendall(raw)
            self.assertEqual(peer.recv(4096), b"")  # Observation, not app delivery.

    def test_return_cookie_is_fresh_but_identical_replay_is_not_frame_identity(self):
        with ExitStack() as stack:
            state, _, pair, seen = self.postpair(stack, native_return=True)
            backend = self.postpair_backend
            challenge = self.challenge(pair, seen)
            self.proof(pair, challenge)
            document = state._document
            self.assertIs(type(document), possession.DocumentPossession)
            self.assertIsNone(state.take_native_observation())
            expected_before = len(backend.requests)

            # Even putting the native cookie on the manager role cannot
            # invoke the relay. The manager receives none of this evidence.
            self.send_return(
                pair.manager, self.native_return_wire(pair, site=pair.manager)
            )
            self.assertEqual(len(backend.requests), expected_before)
            raw = self.native_return_wire(pair)
            self.assertNotIn(b"Origin:", raw)  # Normal top-level GET/iframe navigation.
            wrong_origin = (
                raw[:-2] + b"Origin: " + pair.manager.origin.encode() + b"\r\n\r\n"
            )
            self.send_return(pair.native, wrong_origin)
            self.assertEqual(len(backend.requests), expected_before)
            # Stand-in for a different client that copied the wire evidence.
            # There is no frame identity on either socket. Its request wins
            # even though we designate the second socket "original".
            self.send_return(pair.native, raw)
            self.send_return(pair.native, raw)
            self.assertEqual(len(backend.requests), expected_before + 1)
            request_line, headers = backend.requests[-1]
            self.assertEqual(request_line, "GET /api/info HTTP/1.1")
            self.assertEqual(headers["Host"], pair.native.authority)
            self.assertEqual(headers["Origin"], pair.native.origin)
            self.assertEqual(
                headers["Cookie"],
                native._cookie_name(pair.native.authority) + "=" + _COOKIE,
            )
            self.assertNotIn("Authorization", headers)

            observation = state.take_native_observation()
            self.assertIs(type(observation), possession.NativeRoleObservation)
            self.assertIs(observation.response, document.response)
            self.assertIs(observation.pairing, document.pairing)
            self.assertIsNot(observation.exchange, document.response.exchange)
            self.assertIsNot(observation.exchange, document.manager_exchange)
            self.assertIsNone(state.take_native_observation())
            self.assertIs(state.take_document(), document)

            # An independently authenticated manager browser and original
            # native frame are still missing. No grant or approval is forged.
            identity = observation.response.listening._scope
            scope = access.ManagerScope(
                identity.workspace_id,
                identity.generation,
                identity.container_id,
                "http://127.0.0.1:8001",
                "http://127.0.0.2:8002",
            )
            verify, approve = Mock(), Mock()
            with self.assertRaises(access.ManagerAccessError):
                join.ManagerJoin(
                    scope,
                    observation,
                    document,
                    capabilities=frozenset({access.Capability.STATUS}),
                    observe_owner=Mock(),
                    observe_browser=Mock(),
                    verify_pairing=verify,
                    confirm_local=approve,
                )
            verify.assert_not_called()
            approve.assert_not_called()
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_native_return_rejects_other_cookie_before_relay_without_retry(self):
        with ExitStack() as stack:
            state, _, pair, _ = self.postpair(stack, native_return=True)
            backend = self.postpair_backend
            before = len(backend.requests)
            cookie = (
                native._cookie_name(pair.native.authority)
                + "="
                + "j" * 10
                + "."
                + "k" * 43
            )
            self.send_return(pair.native, self.native_return_wire(pair, cookie=cookie))
            self.send_return(pair.native, self.native_return_wire(pair))
            self.assertEqual(len(backend.requests), before)
            self.assertIsNone(state.take_native_observation())

    def test_fresh_native_return_cannot_be_consumed_after_stop(self):
        with ExitStack() as stack:
            state, _, pair, _ = self.postpair(stack, native_return=True)
            self.send_return(pair.native, self.native_return_wire(pair))
            self.assertIs(
                type(state._native_observation), possession.NativeRoleObservation
            )
            workspace_control.request_stop(self.path)
            self.assertIsNone(state.take_native_observation())

    def test_exact_foreground_mint_and_registered_frame_use_real_ogd(self):
        with ExitStack() as stack:
            backend, transport, pair, processes, phases = self.pair(stack)
            state, result = self.exchange(stack, transport, pair)
            self.assertIsNone(backend.error)
            self.assertEqual(result, backend.raw)
            self.assertNotIn(_CODE.encode(), result)
            self.assertNotIn(_BASIC.encode(), result)
            self.assertIsNone(state.take_document())
            self.assertIsNotNone(state.take_response())
            self.assertIsNone(state.take_response())
            self.assertTrue(transport.mint_retired)
            self.assertEqual(phases, ["foreground"] * 3 + ["frame"] * 2)
            self.assertTrue(
                all(p._confirmed and p._child.returncode == 0 for p in processes)
            )
            requests = backend.requests
            self.assertEqual(
                [start for start, _ in requests],
                [
                    "GET /api/info HTTP/1.1",
                    "GET /api/info HTTP/1.1",
                    "POST /api/pair HTTP/1.1",
                    f"GET /auth/connect/{_CODE} HTTP/1.1",
                    "GET /api/info HTTP/1.1",
                ],
            )
            self.assertEqual(
                [fields.get("Authorization") for _, fields in requests],
                [None, _BASIC, _BASIC, None, None],
            )
            self.assertEqual(
                [fields.get("Cookie") for _, fields in requests],
                [
                    None,
                    None,
                    None,
                    None,
                    native._cookie_name(pair.native.authority) + "=" + _COOKIE,
                ],
            )
            self.assertTrue(
                all(
                    headers["Host"] == pair.native.authority
                    and headers["Origin"] == pair.native.origin
                    for _, headers in requests
                )
            )
            self.assertIs(
                state.coordinator.drain_review().verdict, DrainReview.VERIFIED
            )

    def test_nonzero_mint_retains_original_count_and_does_not_retry(self):
        with ExitStack() as stack:
            backend, transport, _, processes, phases = self.pair(stack, nonzero=1)
            with self.assertRaises(ingress.IngressError):
                transport.bind(manager=lambda *a, **k: None, frame=lambda *a, **k: None)
            (process,) = processes
            self.assertIs(transport._mint_count.process, process)
            self.assertFalse(transport.mint_retired)
            self.assertEqual(process._child.returncode, 7)
            self.assertTrue(process.test_disposed)
            with self.assertRaises(native.NativePairError):
                transport.bind(manager=lambda *a, **k: None, frame=lambda *a, **k: None)
            self.assertFalse(transport.mint_retired)
            self.assertEqual(phases, ["foreground"])
            self.assertEqual(len(backend.requests), 1)

    def test_nonzero_redeem_or_wrong_native_pid_never_writes_pairing_reply(self):
        for nonzero in (4, None):
            with self.subTest(nonzero=nonzero), ExitStack() as stack:
                # Each run gets a fresh exact guest owner/lock claim.
                self.owner = type(self.owner)(
                    self.owner.box, self.path, self.data, guest_stop_token=self.token
                )
                backend, transport, pair, processes, phases = self.pair(
                    stack, nonzero=nonzero, wrong_pid=nonzero is None
                )
                state, result = self.exchange(stack, transport, pair)
                self.assertIsNotNone(backend.raw)
                self.assertEqual(result, b"")
                self.assertIsNone(state.take_response())
                review = state.coordinator.drain_review()
                if nonzero:
                    self.assertIs(review.workers, DrainReview.UNCONFIRMED)
                    (row,) = state.coordinator._workers._workers.values()
                    (activity,) = row.activities.values()
                    self.assertIs(activity.notice.wake.__self__.process, processes[-1])
                    self.assertTrue(processes[-1].test_disposed)
                else:
                    self.assertIs(review.verdict, DrainReview.VERIFIED)
                    self.assertEqual(phases, ["foreground"] * 3 + ["frame"] * 2)
