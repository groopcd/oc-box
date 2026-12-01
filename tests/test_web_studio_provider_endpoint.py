"""Synthetic host-review and original-owner evidence, without endpoint traffic."""

from contextlib import contextmanager, ExitStack
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import web_manager_native_pair as pair
from oc_box import web_manager_stock_composer as composer
from oc_box import web_manager_stock_send as send
from oc_box import web_manager_stock_session as stock_session
from oc_box import web_studio_guest_durable_fence as fence
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_provider_endpoint as endpoint
from oc_box import web_studio_provider_metadata as metadata
from fixture_context import ContextTestCase


_PROFILE = (
    b'{"automations":false,"snapshots":false,"formatter":false,"lsp":false,'
    b'"update":"disable","warming":false,"model":"studio-reviewed-openai/gpt-4.1-mini",'
    b'"providers":{"studio-reviewed-openai":{"package":"@opencode/ai/providers/openai-compatible",'
    b'"settings":{"baseURL":"https://api.openai.com/v1"},"models":{"gpt-4.1-mini":'
    b'{"name":"GPT-4.1 mini","limit":{"context":32000,"output":2000},'
    b'"capabilities":{"tools":false,"input":["text"],"output":["text"]}}}}},'
    b'"policies":[{"action":"plugin.use","resource":"*","effect":"deny"},'
    b'{"action":"provider.use","resource":"*","effect":"deny"},'
    b'{"action":"tool.use","resource":"*","effect":"deny"}]}\n'
)
_PROFILE_DIGEST = sha256(_PROFILE).digest()
_NATIVE_DIGEST = bytes.fromhex(
    "ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152"
)
_PROVIDER = "studio-reviewed-openai"
_MODEL = "gpt-4.1-mini"
_PACKAGE = "@opencode/ai/providers/openai-compatible"


class ReviewedProviderEndpointTests(ContextTestCase):
    def setUp(self):
        root = Path(
            self.enter_context(TemporaryDirectory(prefix="ocb-studio-endpoint-"))
        )
        self.home, self.project = root / "volume", root / "project"
        self.profile = self.home / ".config/opencode/oc-box-profile.json"
        store = self.home / ".local/share/opencode"
        for directory in (
            self.project,
            self.profile.parent,
            store,
            self.home / ".cache",
            self.home / ".local/state",
        ):
            directory.mkdir(parents=True, mode=0o700)
        # Header-only artifact for prepared pins, not a live SQLite store.
        (store / prepared._DB).write_bytes(b"SQLite format 3\0".ljust(100, b"\0"))
        target = fence.RunningGuest("a" * 32, "b" * 64, "synthetic-start", "c" * 32)
        self.plan = endpoint.ResidentExecPlan(
            target, "/work/studio", "/opt/oc-box/runtime/bin/opencode", (), b"s" * 16
        )
        self.producer = object.__new__(endpoint.ResidentOwnerProducer)
        self.producer._owner = SimpleNamespace()
        self.producer._plan = self.plan
        self.producer._prepared_requested = True
        self.producer._attempted = False
        self.producer._child = self.producer._ready = None
        self.producer._custody = self.producer._prepared_owner = None
        self.enter_context(
            patch.object(
                endpoint.ResidentOwnerProducer, "_foreground", return_value=True
            )
        )

    @contextmanager
    def stage(self, content=_PROFILE):
        self.profile.write_bytes(content)
        with prepared.pin(
            str(self.project), str(self.home), deadline=monotonic() + 2
        ) as pins:
            signature = (
                str(self.project),
                self.plan.workdir,
                str(self.home),
                "/home/studio",
            )
            held = endpoint._PreparedWorkspace(self.producer, (signature, None), pins)
            try:
                yield held
            finally:
                held._current = False

    def review(
        self, held, *, profile=_PROFILE_DIGEST, native=_NATIVE_DIGEST, deadline=None
    ):
        return endpoint.pin_prestart_review(
            held,
            approved_profile_digest=profile,
            approved_native_digest=native,
            deadline=monotonic() + 2 if deadline is None else deadline,
        )

    def post_start(self, held):
        target = self.plan.target
        self.identity = identity = endpoint.GuestOwnerIdentity(
            target.workspace_id,
            target.generation,
            target.container_id,
            target.started_at,
            "http://127.0.0.1:8765",
            4242,
            "2.4.1",
        )
        self.custody = custody = object.__new__(endpoint.Custody)
        custody._fixture = None
        custody._held = held
        custody._scope = self.plan
        self.producer._attempted = True
        self.owner = endpoint.HeldResidentOwner(
            SimpleNamespace(identity=identity), None, custody, self.producer
        )
        selected = stock_session.selected_session(
            identity.endpoint, "ses_synthetic_endpoint", self.plan.workdir
        )
        self.selection = metadata._Review(
            identity,
            selected,
            "synthetic-project",
            _PROVIDER,
            _PACKAGE,
            _MODEL,
            _MODEL,
            None,
            None,
        )
        pair = object.__new__(metadata.OriginalPairTransport)
        self.lease = endpoint._ResidentLease(pair, self.owner, identity)
        pair._resident_lease, pair._owner = self.lease, self.owner
        pair._resident_ready, pair._selected = identity, selected
        pair._selected_project = self.selection.project
        # A provider-endpoint review is not an installed native Send review.
        pair._native_send_review = None

    @contextmanager
    def native_observer(self):
        # Isolate test evidence from any real native PID, gateway or engine.
        with ExitStack() as stack:
            stack.enter_context(
                patch.object(
                    endpoint.HeldResidentOwner, "_in_original_scope", return_value=True
                )
            )
            yield stack.enter_context(
                patch.object(
                    endpoint.HeldResidentOwner, "_borrow", return_value=self.identity
                )
            )

    def reads(self, selection):
        where = {"directory": selection.selected.directory}
        root = {
            "id": selection.selected.session,
            "projectID": selection.project,
            "location": where,
            "model": {"id": _MODEL, "providerID": _PROVIDER},
            "time": {"created": 10, "updated": 20},
        }
        provider = {
            "id": _PROVIDER,
            "package": _PACKAGE,
            "name": "Reviewed endpoint",
            "activation": "enabled",
        }
        model = {
            "id": _MODEL,
            "providerID": _PROVIDER,
            "modelID": _MODEL,
            "name": "GPT-4.1 mini",
            "capabilities": {"tools": False, "input": ["text"], "output": ["text"]},
            "status": "active",
            "enabled": True,
            "limit": {"context": 32000, "output": 2000},
            "time": {"released": 0},
            "cost": [],
            "variants": [],
        }
        now = monotonic()
        return tuple(
            metadata._ProjectedRead(self.lease, selection, path, now - ago, value)
            for path, ago, value in (
                (selection.selected.detail, 1.0, root),
                (
                    composer.target(selection.selected, "provider"),
                    0.9,
                    {"location": where, "data": [provider]},
                ),
                (
                    composer.target(selection.selected, "model"),
                    0.8,
                    {"location": where, "data": [model]},
                ),
                (selection.selected.detail, 0.7, dict(root)),
            )
        )

    def observe(self, review, *, lease=None, selection=None, reads=None, deadline=None):
        selection = self.selection if selection is None else selection
        return endpoint.observe_original_owner(
            review,
            self.lease if lease is None else lease,
            selection,
            self.reads(selection) if reads is None else reads,
            deadline=monotonic() + 2 if deadline is None else deadline,
        )

    def test_exact_independently_reviewed_profile_does_not_read_config_again(self):
        self.assertEqual(
            endpoint.EXPECTED_REQUEST_URL, "https://api.openai.com/v1/chat/completions"
        )
        with (
            self.stage() as held,
            patch.object(prepared, "_read", side_effect=AssertionError),
        ):
            with self.review(held) as review:
                self.assertIs(review.held, held)
                self.assertIs(review.plan, self.plan)

    def test_host_cannot_adopt_a_different_profile_by_reviewing_its_hash(self):
        url = b"https://api.openai.com/v1"
        setting = b'"baseURL":"' + url + b'"'
        name = b'"name":"GPT-4.1 mini"'
        policy = b'"action":"provider.use","resource":"*","effect":"deny"'
        changes = (
            ("missing endpoint", setting, b""),
            (
                "package substitution",
                b"openai-compatible",
                b"openai",
            ),
            ("different provider URL", url, b"https://other.invalid/v1"),
            ("URL with userinfo", url, b"https://marker@api.openai.com/v1"),
            ("URL with query", url, url + b"?x=marker"),
            ("credential settings", setting, setting + b',"apiKey":"marker"'),
            (
                "model override",
                name,
                name + b',"settings":{"baseURL":"https://other.invalid/v1"}',
            ),
            (
                "variant override",
                name,
                name
                + b',"variants":{"alt":{"settings":{"baseURL":"https://other.invalid/v1"}}}',
            ),
            (
                "plugin transform",
                b'{"automations"',
                b'{"plugins":["other-plugin"],"automations"',
            ),
            (
                "remote config",
                b'{"automations"',
                b'{"references":["https://other.invalid/config"],"automations"',
            ),
            ("proxy option", setting, setting + b',"proxy":"https://proxy.invalid"'),
            ("redirect option", setting, setting + b',"redirect":"follow"'),
            (
                "provider grant",
                policy,
                b'"action":"provider.use","resource":"studio-reviewed-openai","effect":"allow"',
            ),
            (
                "ambiguous duplicate",
                b'"warming":false',
                b'"warming":true,"warming":false',
            ),
            ("same parsed values, different bytes", b"\n", b""),
        )
        for label, original, changed in changes:
            self.assertIn(original, _PROFILE)
            raw = _PROFILE.replace(original, changed, 1)
            with self.subTest(case=label), self.stage(raw) as held:
                for approved in (_PROFILE_DIGEST, sha256(raw).digest()):
                    with (
                        self.assertRaises(endpoint.EndpointReviewRefusal) as refusal,
                        self.review(held, profile=approved),
                    ):
                        self.fail("An unreviewed staged profile was accepted.")
                    self.assertNotIn("marker", str(refusal.exception))

    def test_wrong_native_review_or_fixture_or_deadline_refuses(self):
        with self.stage() as held:
            for options in (
                {"native": b"\0" * 32},
                {"native": _NATIVE_DIGEST.hex()},
                {"deadline": float("inf")},
                {"deadline": 0},
            ):
                with (
                    self.assertRaises(endpoint.EndpointReviewRefusal),
                    self.review(held, **options),
                ):
                    self.fail("Invalid artifact or time was accepted.")
            # A matching review digest alone cannot adopt a changed native pin.
            with (
                patch.object(endpoint.resident, "_SHA256", "0" * 64),
                self.assertRaises(endpoint.EndpointReviewRefusal),
                self.review(held),
            ):
                self.fail("A changed stock adapter artifact pin was accepted.")
            setattr(self.producer._owner, endpoint._FIXTURE_SCOPE, object())
            with self.assertRaises(endpoint.EndpointReviewRefusal), self.review(held):
                self.fail("The disposable fixture startup was accepted.")

    def test_competing_host_source_refuses_before_native_start(self):
        (self.project / ".opencode").symlink_to("missing")
        with (
            self.stage() as held,
            self.assertRaises(endpoint.EndpointReviewRefusal),
            self.review(held),
        ):
            self.fail("A competing project source was accepted.")

    def test_post_start_uses_independent_stock_reads_but_returns_no_live_endpoint(self):
        with self.stage() as held, self.review(held) as review:
            self.post_start(held)
            with self.native_observer() as borrow:
                self.assertIs(
                    self.observe(review),
                    endpoint.Observation.EFFECTIVE_ENDPOINT_UNAVAILABLE,
                )
                self.assertEqual(borrow.call_count, 3)
            with self.assertRaises(endpoint.EndpointReviewRefusal), self.review(held):
                self.fail(
                    "Post-start owner could supply a replacement pre-start review."
                )
        with self.native_observer() as borrow:
            self.assertIs(self.observe(review), endpoint.Observation.UNVERIFIED)
            borrow.assert_not_called()

    def test_wrong_generation_fixture_and_staged_pin_cannot_borrow(self):
        with self.stage() as held, self.review(held) as review:
            self.post_start(held)
            original = self.lease
            moved = replace(self.identity, generation="e" * 32)
            moved_owner = replace(self.owner, ready=SimpleNamespace(identity=moved))
            moved_lease = replace(original, identity=moved, owner=moved_owner)
            with self.native_observer() as borrow:
                self.assertIs(
                    self.observe(
                        review,
                        lease=moved_lease,
                        selection=replace(self.selection, identity=moved),
                    ),
                    endpoint.Observation.UNVERIFIED,
                )
                self.custody._fixture = object()
                self.assertIs(self.observe(review), endpoint.Observation.UNVERIFIED)
                self.custody._fixture = None
                self.custody._held = endpoint._PreparedWorkspace(
                    self.producer, held._mounts, held._pins
                )
                self.assertIs(self.observe(review), endpoint.Observation.UNVERIFIED)
                borrow.assert_not_called()

    def test_selected_model_resolution_and_current_lease_are_independent(self):
        with self.stage() as held, self.review(held) as review:
            self.post_start(held)
            with self.native_observer() as borrow:
                for changes in (
                    {"provider_id": "openai"},
                    {"variant": "requested-override"},
                    {"model_package": _PACKAGE},
                    {"upstream_model_id": "other-model"},
                ):
                    self.assertIs(
                        self.observe(
                            review, selection=replace(self.selection, **changes)
                        ),
                        endpoint.Observation.UNVERIFIED,
                    )
                borrow.assert_not_called()
                self.assertIs(
                    self.observe(review, reads=()), endpoint.Observation.UNVERIFIED
                )
                borrow.assert_not_called()
                borrow.side_effect = (
                    self.identity,
                    self.identity,
                    replace(self.identity),
                )
                self.assertIs(self.observe(review), endpoint.Observation.UNVERIFIED)
                self.assertEqual(borrow.call_count, 3)

    def test_file_replacement_during_owner_verification_refuses(self):
        with self.stage() as held, self.review(held) as review:
            self.post_start(held)

            def replace_profile(*_args, **_kwargs):
                renamed = self.profile.with_suffix(".new")
                renamed.write_bytes(_PROFILE)
                renamed.replace(self.profile)
                return self.identity

            with self.native_observer() as borrow:
                borrow.side_effect = replace_profile
                self.assertIs(self.observe(review), endpoint.Observation.UNVERIFIED)
                self.assertIs(self.observe(review), endpoint.Observation.UNVERIFIED)

    def bind_send(self, held, review):
        held._provider_review = review
        transport = self.lease.gateway
        transport._send_choice = choice = endpoint._bind_send_choice(
            review,
            self.lease,
            self.selection.selected,
            self.selection.project,
            self.reads(self.selection)[0].value,
            deadline=monotonic() + 2,
        )
        return transport, choice

    def send_routes(self, transport):
        profile, project = self.selection.selected, self.selection.project
        site = SimpleNamespace(
            origin=self.identity.endpoint,
            authority=self.identity.endpoint.removeprefix("http://"),
        )
        transport._pair = SimpleNamespace(native=site, manager=object())
        transport._listening = SimpleNamespace(
            _scope=self.identity, prelisten=transport._pair
        )
        cookie = "synthetic=session"
        transport._stock_cookie_digest = sha256(cookie.encode("ascii")).digest()
        admission = pair.possession._ChatAdmission(
            None, None, pair.possession._ChatProof(None, profile, project, cookie), b""
        )
        chat = pair.possession._ChatAttempt(admission, object(), "synthetic chat input")
        raw = json.dumps(
            {
                "id": "msg_" + "1" * 26,
                "text": "synthetic stock input",
                "files": [],
                "agents": [],
                "skills": [],
                "metadata": {
                    "displayText": "synthetic stock input",
                    "comments": [],
                    "attachments": [],
                    "agent": "build",
                    "model": {"providerID": _PROVIDER, "modelID": _MODEL},
                },
                "delivery": "queue",
            }
        ).encode("ascii")
        entry = object()
        stock = pair.possession._StockSendAttempt(
            None,
            None,
            object(),
            entry,
            send.target(profile),
            profile,
            project,
            send.parse(raw),
        )
        worker = object()
        coordinator = SimpleNamespace(
            _active=SimpleNamespace(),
            _manager=object(),
            _native=object(),
            _workers=object(),
            _worker_current=lambda _site, use: use is worker,
        )
        state = transport._state = SimpleNamespace(
            coordinator=coordinator,
            _lock=Lock(),
            _send_gate=send.Gate(),
            _composer_gate=composer.Gate(),
            _chat=admission,
            _chat_active=None,
            _chat_send_blocked=False,
            _stock_entry=entry,
            _live=lambda: True,
            _chat_write_active=lambda: state._chat_active is not None,
            _return_current=lambda attempt: state._send_gate.active is attempt,
        )
        transport._paired_for = lambda _: stock.pairing

        def route(attempt):
            is_chat = attempt is chat
            state._chat_active = attempt if is_chat else None
            state._send_gate.active = None if is_chat else attempt
            coordinator._active.registration = (
                coordinator._manager if is_chat else coordinator._native,
                None,
                worker,
            )
            coordinator._active.exchange = SimpleNamespace(identity=attempt.exchange)
            deadline = monotonic() + 2
            if is_chat:
                return transport._run_chat(
                    attempt, deadline=deadline, current=lambda: True
                )
            return transport._send_stock(
                attempt, cookie, deadline=deadline, current=lambda: True
            ).raw

        return state, chat, stock, route

    def counted_choice_reads(self, *, change=None):
        info = {
            "version": self.identity.version,
            "pid": self.identity.native_pid,
            "hostname": "synthetic-native",
            "urls": [self.identity.endpoint],
            "paths": {"tmp": "/synthetic-tmp"},
            "capabilities": {"persistentPty": True},
        }
        reads = self.reads(self.selection)
        # Keep distinct root replies even though their revisions initially match.
        replies = [
            (b"/api/info", info),
            *(
                (read.path, read.value if i in (1, 2) else {"data": read.value})
                for i, read in enumerate(reads)
            ),
        ]
        if change is not None:
            change(replies)
        seen = []

        def exchange(scope, request, deadline, cheap, current, **options):
            self.assertIs(scope, self.lease)
            self.assertTrue(cheap() and current(deadline))
            self.assertEqual(set(options), {"workers", "use", "reply_limit"})
            method, path, _ = request.split(b"\r\n", 1)[0].split(b" ")
            self.assertEqual(method, b"GET")
            self.assertNotIn(b"Authorization:", request)
            self.assertIn(b"\r\nCookie: synthetic=session\r\n", request)
            expected, value = replies[len(seen)]
            self.assertEqual(path, expected)
            seen.append(path)
            body = json.dumps(value).encode("ascii")
            return (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )

        return exchange, seen, [path for path, _ in replies]

    def test_both_original_routes_compare_the_same_choice_but_never_write(self):
        with self.stage() as held, self.review(held) as review:
            self.post_start(held)
            with self.native_observer():
                transport, choice = self.bind_send(held, review)
                self.assertEqual(choice.revision, (10, 20))
                state, chat, stock, route = self.send_routes(transport)
                for attempt, refusal in ((chat, "refused"), (stock, send.REFUSED)):
                    exchange, seen, expected = self.counted_choice_reads()
                    observed = []
                    original = transport._observe_send_choice

                    def observe(*args, **kwargs):
                        observed.append(original(*args, **kwargs))

                    with (
                        patch.object(endpoint, "observe_original_owner") as unavailable,
                        patch.object(self.producer, "_foreground", return_value=False),
                        patch.object(
                            transport, "_exchange", side_effect=exchange
                        ) as reads,
                        patch.object(
                            transport, "_observe_send_choice", side_effect=observe
                        ),
                    ):
                        self.assertEqual(route(attempt), refusal)
                        self.assertEqual(reads.call_count, len(expected))
                        unavailable.assert_not_called()
                    self.assertEqual(observed, [choice])
                    self.assertEqual(seen, expected)
                    self.assertIs(transport._send_choice, choice)
                    self.assertIsNone(state._send_gate.dispatched)
                    self.assertFalse(state._send_gate.unconfirmed)

    def test_revision_and_catalog_drift_or_lost_fence_refuse(self):
        with self.stage() as held, self.review(held) as review:
            self.post_start(held)
            with self.native_observer():
                transport, _ = self.bind_send(held, review)
                state, chat, _, route = self.send_routes(transport)

                def changes(detail):
                    return lambda replies: replies[-1][1]["data"].update(detail)

                for change, count in (
                    (changes({"time": {"created": 10, "updated": 21}}), 5),
                    (changes({"model": {"id": _MODEL, "providerID": "other"}}), 5),
                    (changes({"revert": {}}), 5),
                    (
                        lambda replies: replies[2][1]["data"][0].update(
                            activation="auto"
                        ),
                        4,
                    ),
                ):
                    with self.subTest(count=count):
                        exchange, seen, _ = self.counted_choice_reads(change=change)
                        with patch.object(transport, "_exchange", side_effect=exchange):
                            self.assertEqual(route(chat), "refused")
                        self.assertEqual(len(seen), count)
                state._send_gate.unconfirmed = True
                with patch.object(transport, "_exchange") as exchange:
                    self.assertEqual(route(chat), "refused")
                    exchange.assert_not_called()
                state._send_gate.unconfirmed = False
                state._chat_send_blocked = True
                with patch.object(transport, "_exchange") as exchange:
                    self.assertEqual(route(chat), "refused")
                    exchange.assert_not_called()

    def test_stock_model_metadata_cannot_substitute_or_add_a_variant(self):
        with self.stage() as held, self.review(held) as review:
            self.post_start(held)
            with self.native_observer():
                transport, _ = self.bind_send(held, review)
                state, _, stock, route = self.send_routes(transport)
                for model in (
                    {"providerID": "unreviewed", "modelID": _MODEL},
                    {"providerID": _PROVIDER, "modelID": _MODEL, "variant": "override"},
                ):
                    raw = json.loads(stock.prompt.raw)
                    raw["metadata"]["model"] = model
                    prompt = send.parse(json.dumps(raw).encode("ascii"))
                    # The exact stock bytes decide, not the mutable Prompt projection.
                    prompt.model.update(providerID=_PROVIDER, modelID=_MODEL)
                    prompt.model.pop("variant", None)
                    with patch.object(transport, "_exchange") as exchange:
                        self.assertEqual(
                            route(replace(stock, prompt=prompt)), send.REFUSED
                        )
                        exchange.assert_not_called()
                    self.assertIsNone(state._send_gate.dispatched)
                    state._send_gate.seen.clear()

    def test_choice_rechecks_profile_after_the_last_counted_read(self):
        with self.stage() as held, self.review(held) as review:
            self.post_start(held)
            with self.native_observer():
                transport, _ = self.bind_send(held, review)
                state, chat, _, route = self.send_routes(transport)
                exchange, seen, expected = self.counted_choice_reads()

                def replace_after_read(*args, **kwargs):
                    raw = exchange(*args, **kwargs)
                    if seen == expected:
                        replacement = self.profile.with_suffix(".new")
                        replacement.write_bytes(_PROFILE)
                        replacement.replace(self.profile)
                    return raw

                with patch.object(
                    transport, "_exchange", side_effect=replace_after_read
                ):
                    self.assertEqual(route(chat), "refused")
                self.assertEqual(seen, expected)
                self.assertFalse(review.config._current)
                self.assertIsNone(state._send_gate.dispatched)

    def test_only_the_original_fixture_custody_uses_the_existing_lane(self):
        with self.stage() as held:
            self.post_start(held)
            transport = self.lease.gateway
            self.custody._fixture = object.__new__(pair._FixtureStartup)
            # The setup arm is already absent; do not require or revive it.
            with patch.object(transport, "_observe_send_choice") as observe:
                self.assertIsNone(transport._check_send_lane(self.lease, None, None))
                observe.assert_not_called()
                self.custody._fixture = object()
                with self.assertRaises(pair.native.NativePairError):
                    transport._check_send_lane(self.lease, None, None)
                observe.assert_called_once()


if __name__ == "__main__":
    unittest.main()
