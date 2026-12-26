"""Loopback HTTP framing through the original owner-bound registered workers."""

import base64
from contextlib import ExitStack, suppress
from dataclasses import replace
import socket
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_reservations as ports
from oc_box import web_manager_stock_session as stock_session
from oc_box import web_native_pair as native
from oc_box import workspace_control
from oc_box.web_guest_worker_drain import DrainReview
from guest_owner_fixture import GuestOwnerFixture


_VALUE = bytes(range(32))
_WORD = base64.urlsafe_b64encode(_VALUE).rstrip(b"=")
_ENROLL = b"invite=" + _WORD + b"&key=" + _WORD
_PIN = b"slot=" + _WORD + b"&commitment=" + _WORD + b"&proof=" + _WORD
_REDEEM = b"binding=" + _WORD + b"&opening=" + _WORD
_PROOF = bytes(range(32, 64))


def wire(site, method, path, *, origin=None, body=b"", headers=()):
    fields = [b"Host: " + site.authority.encode("ascii")]
    if origin is not None:
        fields.append(b"Origin: " + origin.encode("ascii"))
    if body:
        fields.extend(
            (
                b"Content-Type: " + ingress._FORM,
                b"Content-Length: " + str(len(body)).encode(),
            )
        )
    fields.extend(headers)
    return (
        b"\r\n".join([b" ".join((method, path, b"HTTP/1.1")), *fields, b"", b""]) + body
    )


class AbsentRouteTests(unittest.TestCase):
    """Studio offers no session merge, session restore or raw import route."""

    ABSENT = (
        b"/oc-box/studio/session-restore/propose",
        b"/oc-box/studio/session-restore/status",
        b"/oc-box/studio/session-merge/propose",
        b"/oc-box/studio/session-merge/status",
        b"/api/experimental/session/import",
    )

    def parse(self, role, path, fields):
        site = SimpleNamespace(role=role, authority="a" * 32 + ".localhost:13456")
        site.origin = "http://" + site.authority
        body = b"x" * ingress._form_size(fields)
        request = wire(site, b"POST", path, origin=site.origin, body=body)
        return ingress._head(
            request.partition(b"\r\n\r\n")[0],
            site,
            manager_reads=True,
            manager_settings=True,
            chat=True,
            live_attach_chat=True,
            session_ready=True,
            terminal_enabled=True,
        )

    def test_session_merge_restore_and_import_are_not_routed(self):
        operation, _, fields, _ = ingress._SESSION_ACTION_RULES[
            b"POST " + ingress.SESSION_ACTION_PROPOSE_PATH + b" HTTP/1.1"
        ]
        # The same request shape reaches a route that Studio does offer.
        self.assertIs(
            self.parse(
                ports.Role.MANAGER, ingress.SESSION_ACTION_PROPOSE_PATH, fields
            )[0],
            operation,
        )
        for path in self.ABSENT:
            for role in (ports.Role.MANAGER, ports.Role.NATIVE):
                with self.subTest(path=path, role=role):
                    with self.assertRaises(ingress.IngressError):
                        self.parse(role, path, fields)
            with self.subTest(path=path, tables=True):
                start = b"POST " + path + b" HTTP/1.1"
                for table in (
                    ingress._READ_RULES,
                    ingress._SETTINGS_RULES,
                    ingress._SESSION_ACTION_RULES,
                ):
                    self.assertNotIn(start, table)
                self.assertNotIn(
                    (b"POST", path),
                    [rule[1:3] for rule in ingress._RULES + ingress._PAGE_RULES],
                )


class IngressTests(GuestOwnerFixture, unittest.TestCase):
    def test_factory_scoped_read_opcodes_require_full_local_studio_and_a_body(self):
        full = {
            "read_only_chat": False,
            "send_only_chat": False,
            "manager_settings": True,
            "live_attach_chat": True,
            "factory": True,
        }
        for opcode in (24, 25):
            ingress._validate_chat_prefix(opcode, ingress._CHAT_HEADER + 1, **full)
            for overrides in (
                {"read_only_chat": True},
                {"send_only_chat": True},
                {"live_attach_chat": False},
                {"factory": False},
            ):
                with (
                    self.subTest(opcode=opcode, overrides=overrides),
                    self.assertRaises(ingress.IngressError),
                ):
                    ingress._validate_chat_prefix(
                        opcode, ingress._CHAT_HEADER + 1, **{**full, **overrides}
                    )
            with self.subTest(opcode=opcode), self.assertRaises(ingress.IngressError):
                ingress._validate_chat_prefix(opcode, ingress._CHAT_HEADER, **full)

    def test_only_the_factory_write_opcode_takes_a_longer_body(self):
        full = {
            "read_only_chat": False,
            "send_only_chat": False,
            "manager_settings": True,
            "live_attach_chat": True,
            "factory": True,
        }
        longer = ingress._CHAT_HEADER + ingress._CHAT_TEXT_MAX + 1
        largest = ingress._CHAT_HEADER + ingress._CHAT_ORCH_MAX
        ingress._validate_chat_prefix(25, longer, **full)
        ingress._validate_chat_prefix(25, largest, **full)
        for opcode, size in ((24, longer), (25, largest + 1)):
            with self.subTest(opcode=opcode), self.assertRaises(ingress.IngressError):
                ingress._validate_chat_prefix(opcode, size, **full)
        with self.assertRaises(ingress.IngressError):
            ingress._validate_chat_prefix(26, ingress._CHAT_HEADER + 1, **full)

    def test_the_retired_factory_opcodes_are_refused(self):
        full = {
            "read_only_chat": False,
            "send_only_chat": False,
            "manager_settings": True,
            "live_attach_chat": True,
            "factory": True,
        }
        for opcode in (20, 21, 22, 23):
            for size in (ingress._CHAT_HEADER, ingress._CHAT_HEADER + 1):
                with (
                    self.subTest(opcode=opcode, size=size),
                    self.assertRaises(ingress.IngressError),
                ):
                    ingress._validate_chat_prefix(opcode, size, **full)

    def test_alternate_view_basic_credentials_are_no_longer_accepted(self):
        native_site = SimpleNamespace(
            role=ports.Role.NATIVE,
            authority="native." + "a" * 32 + ".localhost:13457",
        )
        native_site.origin = "http://" + native_site.authority
        manager = SimpleNamespace(
            role=ports.Role.MANAGER,
            authority="manager." + "a" * 32 + ".localhost:13456",
        )
        manager.origin = "http://" + manager.authority
        profile = stock_session.selected_session(
            native_site.origin,
            "ses_fixture",
            "/synthetic/project",
            live=True,
        )
        authorization = b"Authorization: Basic " + base64.b64encode(
            b"opencode:rune-" + _WORD
        )

        def parse(site, method, path, *, headers=(authorization,)):
            request = wire(site, method, path, headers=headers)
            return ingress._head(
                request.partition(b"\r\n\r\n")[0],
                site,
                stock_version="2.6.1",
                selected=profile,
                deferred_mount=True,
                chat=True,
            )

        for site, verb, path in (
            (manager, b"GET", ingress.MANAGER_PATH),
            (native_site, b"GET", profile.detail),
            (native_site, b"GET", b"/api/session/ses_foreign"),
            (native_site, b"GET", b"/boot.js?v=abcd"),
            (native_site, b"POST", b"/?session=ses_fixture"),
        ):
            with self.subTest(role=site.role, method=verb, path=path):
                with self.assertRaises(ingress.IngressError):
                    parse(site, verb, path)
        cookie = b"Cookie: opencode_session_13457=" + b"r" * 10 + b"." + b"s" * 43
        self.assertIs(
            parse(native_site, b"GET", profile.detail, headers=(cookie,))[0],
            ingress.Operation.STOCK_SESSION,
        )
        with self.assertRaises(ingress.IngressError):
            parse(native_site, b"GET", profile.detail, headers=(authorization, cookie))

    def test_selected_send_only_frames_both_sends_and_only_its_model_prelude(self):
        manager = SimpleNamespace(
            role=ports.Role.MANAGER,
            origin="http://manager." + "a" * 32 + ".localhost:13456",
        )
        original = SimpleNamespace(
            role=ports.Role.NATIVE,
            origin="http://native." + "a" * 32 + ".localhost:13457",
        )
        for site in (manager, original):
            site.authority = site.origin.removeprefix("http://")
        selected = stock_session.selected_session(
            original.origin, "ses_fixture", "/synthetic/project"
        )
        page = ingress.page.load(
            SimpleNamespace(manager=manager, native=original),
            selected=selected,
            chat=True,
            send_only_chat=True,
        )
        self.assertIn(b"Studio browser: Send-only milestone.", page.html)
        self.assertIn(b'data-send-only="true"', page.html)
        self.assertIn(b'id="workspace-studio-composer"', page.html)
        self.assertNotIn(b'id="studio-workspace-actions"', page.html)
        self.assertIsNone(page.settings_panel)
        self.assertIsNotNone(page.chat_composer)
        workspace_page = ingress.page.load(
            SimpleNamespace(manager=manager, native=original),
            selected=selected,
            chat=True,
            send_only_chat=True,
            settings=True,
            workspace_only=True,
        )
        self.assertIn(b"Studio browser: reviewed workspace.", workspace_page.html)
        self.assertIn(b'data-send-only="true"', workspace_page.html)
        self.assertNotIn(b'id="studio-workspace-actions"', workspace_page.html)
        self.assertIsNotNone(workspace_page.settings_panel)
        self.assertIsNotNone(workspace_page.chat_composer)
        self.assertIsNone(workspace_page.terminal_assets)
        self.assertNotIn(b'id="studio-terminal"', workspace_page.html)
        self.assertNotIn(b"ws://", workspace_page.html)
        terminal_page = ingress.page.load(
            SimpleNamespace(manager=manager, native=original),
            selected=selected,
            chat=True,
            send_only_chat=True,
            settings=True,
            workspace_only=True,
            terminal=True,
        )
        self.assertIn(b'id="studio-terminal" hidden', terminal_page.html)
        self.assertEqual(
            tuple(terminal_page.terminal_assets), ingress.page.TERMINAL_PATHS
        )
        self.assertIn(
            b"connect-src 'self' ws://" + manager.authority.encode() + b";",
            terminal_page.html,
        )
        self.assertNotIn(b"ws://", terminal_page.frame_policy)
        with self.assertRaises(ValueError):
            ingress.page.load(
                SimpleNamespace(manager=manager, native=original),
                selected=selected,
                chat=True,
                send_only_chat=True,
                terminal=True,
            )
        cookie = (
            "Cookie: "
            + native._cookie_name(original.authority)
            + "="
            + "r" * 10
            + "."
            + "s" * 43
        ).encode()

        def frame(site, method, path, *, body=b"", content_type=None, **options):
            headers = (cookie,) if site is original else ()
            if content_type is not None:
                headers += (
                    b"Content-Type: " + content_type,
                    b"Content-Length: " + str(len(body)).encode(),
                )
                body = b""  # The head classifier validates framing, not body contents.
            raw = wire(
                site, method, path, origin=site.origin, body=body, headers=headers
            )
            return ingress._head(raw.partition(b"\r\n\r\n")[0], site, **options)

        send_only = dict(send_only_chat=True, chat=True, manager_reads=True)
        for path, operation in (
            (
                ingress.page.SETTINGS_PANEL_PATH,
                ingress.Operation.MANAGER_SETTINGS_PANEL,
            ),
            *(
                (path, ingress.Operation.MANAGER_TERMINAL_ASSET)
                for path in ingress.page.TERMINAL_PATHS
            ),
        ):
            with self.subTest(path=path):
                with self.assertRaises(ingress.IngressError):
                    frame(manager, b"GET", path, **send_only, terminal_enabled=True)
                if operation is ingress.Operation.MANAGER_TERMINAL_ASSET:
                    self.assertIs(
                        frame(
                            manager,
                            b"GET",
                            path,
                            chat=True,
                            manager_reads=True,
                            manager_settings=True,
                            terminal_enabled=True,
                        )[0],
                        operation,
                    )
                self.assertIs(
                    frame(
                        manager,
                        b"GET",
                        path,
                        **send_only,
                        workspace_only=True,
                        terminal_enabled=True,
                        manager_settings=True,
                    )[0],
                    operation,
                )
                with self.assertRaises(ingress.IngressError):
                    frame(
                        original,
                        b"GET",
                        path,
                        **send_only,
                        workspace_only=True,
                        terminal_enabled=True,
                    )
        operation, *_ = frame(
            manager,
            b"POST",
            ingress.CHAT_PATH,
            body=b"x" * (ingress._CHAT_HEADER + 1),
            content_type=b"application/octet-stream",
            **send_only,
        )
        self.assertIs(operation, ingress.Operation.CHAT)
        operation, *_ = frame(
            manager, b"POST", ingress.READ_CHALLENGE_PREFIX + b"approval", **send_only
        )
        self.assertIs(operation, ingress.Operation.APPROVAL_CHALLENGE)
        stock = dict(selected=selected, composer_enabled=True, send_enabled=True)
        operation, *_ = frame(
            original,
            b"POST",
            ingress.stock_send.target(selected),
            body=b"{}",
            content_type=b"application/json",
            **send_only,
            **stock,
        )
        self.assertIs(operation, ingress.Operation.STOCK_SEND)
        for kind in ("provider", "model", "agent"):
            operation, *_ = frame(
                original,
                b"GET",
                ingress.composer.target(selected, kind),
                **send_only,
                **stock,
            )
            self.assertIs(operation, ingress.Operation.STOCK_COMPOSER)
        mount_body = b"challenge=" + _WORD + b"&proof=" + _WORD
        operation, phases, *_ = frame(
            original, b"POST", selected.mount, body=mount_body, **send_only, **stock
        )
        self.assertIs(operation, ingress.Operation.ORIGINAL_MOUNT)
        self.assertEqual(phases, (ingress.Phase.DOCUMENT_PROVED,))
        body = b'{"model":{"id":"fixture","providerID":"test"}}'
        model = ingress.composer.target(selected, "model", mutation=True)
        operation, phases, _, size, *_ = frame(
            original,
            b"POST",
            model,
            body=body,
            content_type=b"application/json",
            **send_only,
            **stock,
        )
        self.assertIs(operation, ingress.Operation.STOCK_CHOICE)
        self.assertEqual(phases, (ingress.Phase.DOCUMENT_PROVED,))
        self.assertEqual(size, len(body))
        for site, path, mode in (
            (original, model, {"read_only_chat": True}),
            (original, b"/api/session/ses_foreign/model", send_only),
            (
                original,
                ingress.composer.target(selected, "agent", mutation=True),
                send_only,
            ),
            (manager, model, send_only),
        ):
            with (
                self.subTest(role=site.role, path=path, mode=mode),
                self.assertRaises(ingress.IngressError),
            ):
                frame(
                    site,
                    b"POST",
                    path,
                    body=body,
                    content_type=b"application/json",
                    **mode,
                    **stock,
                )
        for path, body, expected in (
            (
                ingress.SETTINGS_CHALLENGE_PATH,
                b"",
                ingress.Operation.SETTINGS_CHALLENGE,
            ),
            (
                ingress.SESSION_ACTION_PROPOSE_PATH,
                b"catalog=" + _WORD + b"&word=" + _WORD + b"&proof=" + _WORD,
                ingress.Operation.SESSION_ACTION_PROPOSE,
            ),
        ):
            with self.subTest(path=path):
                with self.assertRaises(ingress.IngressError):
                    frame(
                        manager,
                        b"POST",
                        path,
                        body=body,
                        manager_settings=True,
                        **send_only,
                    )
                operation, *_ = frame(
                    manager,
                    b"POST",
                    path,
                    body=body,
                    manager_settings=workspace_page.settings_panel is not None,
                    workspace_only=workspace_page.workspace_only,
                    send_only_chat=workspace_page.send_only_chat,
                    chat=True,
                    manager_reads=True,
                )
                self.assertIs(operation, expected)
                with self.assertRaises(ingress.IngressError):
                    frame(
                        original,
                        b"POST",
                        path,
                        body=body,
                        manager_settings=True,
                        workspace_only=True,
                        **send_only,
                        **stock,
                    )
        with self.assertRaises(ingress.IngressError):
            frame(
                original,
                b"POST",
                ingress.composer.target(selected, "agent", mutation=True),
                body=body,
                content_type=b"application/json",
                manager_settings=True,
                workspace_only=True,
                **send_only,
                **stock,
            )
        with self.assertRaises(ingress.IngressError):
            frame(
                original,
                b"GET",
                b"/api/experimental/session/"
                + selected.session.encode()
                + b"/terminal",
                **send_only,
                **stock,
            )

    def run_pair(self, stack, phase, *, when_observed=None, native=True):
        proof = self.seal(stack)
        allocation = ports.DualReservations()
        stack.callback(allocation.close)
        pair = allocation.take()
        received, state = [], []

        def observe(listening, *, deadline):
            snapshot = state[0]
            if when_observed is not None:
                when_observed()
            return snapshot

        def handler(request, *, deadline, current):
            received.append((request, current, current()))

        coordinator = ingress.bind_ingress(
            proof,
            allocation,
            pair,
            observe_phase=observe,
            manager=handler,
            native=handler if native else None,
        )
        state.append(ingress.PhaseSnapshot(coordinator._listening, phase))
        stack.callback(coordinator.drain_review)
        self.assertTrue(coordinator.start())
        return coordinator, pair, received, state

    def peer(self, site):
        return socket.create_connection(site.address, timeout=4)

    def ended(self, peer):
        try:
            self.assertEqual(peer.recv(1), b"")
        except ConnectionResetError:
            pass  # Closing an unread invalid request may reset instead of EOF.

    def send(self, site, raw):
        with self.peer(site) as peer:
            peer.sendall(raw)
            self.ended(peer)

    def test_exact_bootstrap_actions_and_firefox_form_origin(self):
        with ExitStack() as stack:
            coordinator, pair, received, state = self.run_pair(
                stack, ingress.Phase.INVITED
            )
            tests = (
                (
                    ingress.Phase.INVITED,
                    pair.manager,
                    b"GET",
                    ingress.MANAGER_PATH,
                    None,
                    b"",
                    ingress.Operation.MANAGER_DOCUMENT,
                    0,
                ),
                (
                    ingress.Phase.INVITED,
                    pair.manager,
                    b"POST",
                    ingress.MANAGER_PATH,
                    pair.manager.origin,
                    _ENROLL,
                    ingress.Operation.ENROLL,
                    2,
                ),
                (
                    ingress.Phase.REGISTERED,
                    pair.native,
                    b"GET",
                    ingress.NATIVE_PATH,
                    None,
                    b"",
                    ingress.Operation.NATIVE_DOCUMENT,
                    0,
                ),
                (
                    ingress.Phase.REGISTERED,
                    pair.manager,
                    b"POST",
                    ingress.MANAGER_PATH,
                    pair.manager.origin,
                    _PIN,
                    ingress.Operation.PIN,
                    3,
                ),
                (
                    ingress.Phase.PINNED,
                    pair.native,
                    b"GET",
                    ingress.NATIVE_PATH,
                    pair.native.origin,
                    b"",
                    ingress.Operation.NATIVE_DOCUMENT,
                    0,
                ),
                (
                    ingress.Phase.PINNED,
                    pair.native,
                    b"POST",
                    ingress.NATIVE_PATH,
                    pair.native.origin,
                    _REDEEM,
                    ingress.Operation.REDEEM,
                    2,
                ),
            )
            for phase, site, method, path, origin, body, operation, count in tests:
                with self.subTest(operation=operation):
                    state[0] = replace(state[0], phase=phase)
                    self.send(
                        site,
                        wire(
                            site,
                            method,
                            path,
                            origin=origin,
                            body=body,
                            headers=(b"Sec-Fetch-Dest: iframe",),
                        ),
                    )
                    [(request, current, worker_current)] = received
                    received.clear()
                    self.assertIs(request.operation, operation)
                    self.assertIs(request.role, site.role)
                    self.assertEqual(request.fields, (_VALUE,) * count)
                    self.assertEqual(request.origin, origin)
                    self.assertTrue(worker_current)
                    self.assertFalse(current())  # Not transferable out of its worker.
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_wrong_role_host_origin_and_unsupported_framing_never_dispatch(self):
        with ExitStack() as stack:
            coordinator, pair, received, state = self.run_pair(
                stack, ingress.Phase.PINNED
            )
            site = pair.native
            valid = wire(
                site, b"POST", ingress.NATIVE_PATH, origin=site.origin, body=_REDEEM
            )
            get = wire(site, b"GET", ingress.NATIVE_PATH)
            bad = {
                "manager Host": valid.replace(
                    site.authority.encode(), pair.manager.authority.encode(), 1
                ),
                "manager Origin": wire(
                    site,
                    b"POST",
                    ingress.NATIVE_PATH,
                    origin=pair.manager.origin,
                    body=_REDEEM,
                ),
                "missing Origin despite metadata": wire(
                    site,
                    b"POST",
                    ingress.NATIVE_PATH,
                    body=_REDEEM,
                    headers=(b"Sec-Fetch-Site: same-origin",),
                ),
                "null Origin": wire(
                    site, b"POST", ingress.NATIVE_PATH, origin="null", body=_REDEEM
                ),
                "sibling GET Origin": wire(
                    site, b"GET", ingress.NATIVE_PATH, origin=pair.manager.origin
                ),
                "duplicate Origin": wire(
                    site,
                    b"POST",
                    ingress.NATIVE_PATH,
                    origin=site.origin,
                    body=_REDEEM,
                    headers=(b"origin: " + site.origin.encode(),),
                ),
                "other role method/target": wire(site, b"GET", ingress.MANAGER_PATH),
                "native code": wire(site, b"GET", b"/auth/connect/synthetic"),
                "native fallback": wire(site, b"GET", b"/api/info"),
                "query": wire(site, b"GET", ingress.NATIVE_PATH + b"?a=b"),
                "absolute target": wire(
                    site, b"GET", site.origin.encode() + ingress.NATIVE_PATH
                ),
                "HTTP/1.0": get.replace(b"HTTP/1.1", b"HTTP/1.0"),
                "upgrade": wire(
                    site, b"GET", ingress.NATIVE_PATH, headers=(b"Upgrade: websocket",)
                ),
                "proxy": wire(
                    site,
                    b"GET",
                    ingress.NATIVE_PATH,
                    headers=(b"X-Forwarded-Host: synthetic",),
                ),
                "credential": wire(
                    site, b"GET", ingress.NATIVE_PATH, headers=(b"Cookie: synthetic=1",)
                ),
                "authorization": wire(
                    site,
                    b"GET",
                    ingress.NATIVE_PATH,
                    headers=(b"Authorization: synthetic",),
                ),
                "chunked": wire(
                    site,
                    b"GET",
                    ingress.NATIVE_PATH,
                    headers=(b"Transfer-Encoding: chunked",),
                ),
                "duplicate length": wire(
                    site,
                    b"POST",
                    ingress.NATIVE_PATH,
                    origin=site.origin,
                    body=_REDEEM,
                    headers=(b"content-length: 1",),
                ),
                "oversize length": valid.replace(
                    b"Content-Length: ", b"Content-Length: 9"
                ),
                "noncanonical form": valid[:-1] + b"B",
                "oversize head": wire(
                    site,
                    b"GET",
                    ingress.NATIVE_PATH,
                    headers=(b"X-Pad: " + b"a" * ingress._HEAD_LIMIT,),
                ),
                "coalesced GET": get + get,
                "coalesced form": valid + get,
            }
            for case, raw in bad.items():
                with self.subTest(case=case):
                    self.send(site, raw)
                    self.assertEqual(received, [])
            self.send(pair.manager, wire(pair.manager, b"GET", ingress.NATIVE_PATH))
            self.assertEqual(received, [])
            state[0] = replace(state[0], phase=ingress.Phase.INVITED)
            self.send(site, get)
            self.assertEqual(received, [])
            state[0] = replace(
                state[0],
                listening=replace(state[0].listening),
                phase=ingress.Phase.PINNED,
            )
            self.send(site, get)
            self.assertEqual(received, [])
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_revocation_phase_replacement_and_surplus_while_request_is_pending(self):
        for scenario in ("phase", "stop", "queued surplus"):
            with self.subTest(scenario=scenario), ExitStack() as stack:
                if scenario != "phase":
                    # The prior owner spent its one-shot binding. Use a new
                    # original proof in a new lifecycle scope for this trial.
                    self.owner = type(self.owner)(
                        self.owner.box,
                        self.path,
                        self.data,
                        guest_stop_token=self.token,
                    )
                entered, proceed = Event(), Event()
                calls = []

                def observe():
                    calls.append(None)
                    if len(calls) == (2 if scenario == "queued surplus" else 1):
                        entered.set()
                        proceed.wait(3)

                coordinator, pair, received, state = self.run_pair(
                    stack, ingress.Phase.PINNED, when_observed=observe
                )
                site = pair.native
                raw = wire(
                    site, b"POST", ingress.NATIVE_PATH, origin=site.origin, body=_REDEEM
                )
                try:
                    with self.peer(site) as peer:
                        peer.sendall(raw if scenario == "queued surplus" else raw[:-1])
                        self.assertTrue(entered.wait(2))
                        if scenario == "phase":
                            state[0] = replace(
                                state[0]
                            )  # Same phase value, new record.
                        elif scenario == "stop":
                            workspace_control.request_stop(self.path)
                        with suppress(BrokenPipeError, ConnectionResetError):
                            peer.sendall(
                                b"x" if scenario == "queued surplus" else raw[-1:]
                            )
                        proceed.set()
                        self.ended(peer)
                finally:
                    proceed.set()
                self.assertEqual(received, [])
                if scenario == "stop":
                    self.assertTrue(coordinator._fenced.is_set())
                    self.token = workspace_control.capture(self.path)
                self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_unclaimed_and_substituted_worker_do_not_read_or_dispatch(self):
        with ExitStack() as stack:
            coordinator, pair, received, _ = self.run_pair(
                stack, ingress.Phase.INVITED, native=False
            )
            self.send(pair.native, wire(pair.native, b"GET", ingress.NATIVE_PATH))
            exchange = ingress._exchange
            checked = Event()

            def substitution(bound, site, use, observe, handle):
                self.assertFalse(bound._worker_current(pair.native, use))
                self.assertFalse(bound._worker_current(site, replace(use)))
                exchange(bound, pair.native, use, observe, handle)
                exchange(bound, site, replace(use), observe, handle)
                checked.set()

            with patch.object(ingress, "_exchange", side_effect=substitution):
                self.send(
                    pair.manager, wire(pair.manager, b"GET", ingress.MANAGER_PATH)
                )
            self.assertTrue(checked.is_set())
            self.assertEqual(received, [])
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_incomplete_head_is_bounded_without_revoking_the_pair(self):
        with ExitStack() as stack:
            coordinator, pair, received, _ = self.run_pair(stack, ingress.Phase.INVITED)
            raw = wire(pair.manager, b"GET", ingress.MANAGER_PATH)
            with patch.object(ingress, "_REQUEST_SECONDS", 0.25):
                self.send(pair.manager, raw[:-1])
            self.assertEqual(received, [])
            self.assertFalse(coordinator._fenced.is_set())
            self.send(pair.manager, raw)
            self.assertEqual(len(received), 1)
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)


class _TerminalBroker:
    """Stands in for the live Studio terminal broker at the ingress seam."""

    def __init__(self):
        self.challenged, self.served = [], []
        self.nonce = _VALUE
        self.on_challenge = None

    def challenge(self, use, *, proof, deadline):
        self.challenged.append(proof)
        if self.on_challenge is not None:
            self.on_challenge()
        return self.nonce

    def serve(self, use, upgrade, *, deadline):
        self.served.append(upgrade)
        use.stream.settimeout(2)
        use.stream.sendall(upgrade.reply)


class TerminalHandshakeTests(GuestOwnerFixture, unittest.TestCase):
    """The browser terminal challenge and upgrade live Studio serves."""

    def listen(self, stack, *, broker=True, **page_changes):
        proof = self.seal(stack)
        allocation = ports.DualReservations()
        stack.callback(allocation.close)
        pair = self.pair = allocation.take()
        page = ingress.page.load(
            pair,
            selected=stock_session.selected_session(
                pair.native.origin, "ses_fixture", "/synthetic/project", live=True
            ),
            chat=True,
            settings=True,
            auto_panels=True,
            terminal=True,
            single_lifetime_terminal=False,
        )
        self.broker = _TerminalBroker()
        self.lookups = 0
        self.dispatched = []
        self.on_phase = self.on_lookup = None

        def run_once(name):
            hook = getattr(self, name)
            setattr(self, name, None)
            if hook is not None:
                hook()

        def observe(listening, *, role, deadline):
            run_once("on_phase")
            return self.snapshot

        def lookup():
            self.lookups += 1
            run_once("on_lookup")
            return self.broker

        def handler(request, *, deadline, current):
            self.dispatched.append(request.operation)

        coordinator = ingress.bind_ingress(
            proof,
            allocation,
            pair,
            observe_phase=observe,
            manager=handler,
            native=handler,
            _manager_reads=True,
            _manager_page=replace(page, **page_changes),
            _terminal_broker=lookup if broker else None,
        )
        self.snapshot = ingress.PhaseSnapshot(
            coordinator._listening, ingress.Phase.MANAGER_READS
        )
        stack.callback(coordinator.drain_review)
        self.assertTrue(coordinator.start())
        return coordinator

    def challenge(
        self,
        *,
        method=b"POST",
        path=ingress.terminal_wire.CHALLENGE_PATH,
        origin=...,
        content_type=b"application/octet-stream",
        length=b"32",
        body=_PROOF,
        headers=(),
    ):
        site = self.pair.manager
        headers = list(headers)
        if content_type is not None:
            headers.append(b"Content-Type: " + content_type)
        if length is not None:
            headers.append(b"Content-Length: " + length)
        origin = site.origin if origin is ... else origin
        return wire(site, method, path, origin=origin, headers=headers) + body

    def upgrade(self, *, site=None, origin=..., proof=True, headers=()):
        site = site or self.pair.manager
        protocol = ingress.terminal_wire.PROTOCOL
        if proof:
            protocol += b", oc-box.proof." + b".".join(
                base64.urlsafe_b64encode(value).rstrip(b"=")
                for value in (_VALUE, _PROOF)
            )
        return wire(
            site,
            b"GET",
            ingress.terminal_wire.PATH,
            origin=site.origin if origin is ... else origin,
            headers=(
                b"Connection: Upgrade",
                b"Upgrade: websocket",
                b"Sec-WebSocket-Version: 13",
                b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                b"Sec-WebSocket-Protocol: " + protocol,
                *headers,
            ),
        )

    def exchange(self, raw, *, site=None, pause=None, act=None):
        """Return the whole reply, optionally acting while ingress is paused."""
        entered, proceed = Event(), Event()

        def hold():
            entered.set()
            proceed.wait(3)

        if pause is not None:
            setattr(self, pause, hold)
        address = (site or self.pair.manager).address
        with socket.create_connection(address, timeout=4) as peer:
            peer.sendall(raw)
            if pause is not None:
                try:
                    self.assertTrue(entered.wait(2))
                    act(peer)
                finally:
                    proceed.set()
            reply = bytearray()
            # Closing with unread surplus may reset instead of ending cleanly.
            with suppress(ConnectionResetError):
                while chunk := peer.recv(4096):
                    reply += chunk
        return bytes(reply)

    def replace_phase(self):
        self.snapshot = replace(self.snapshot)  # Same values, another record.

    def assert_challenge_accepted(self):
        before = len(self.broker.challenged)
        head, _, word = self.exchange(self.challenge()).partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 200 OK\r\n"), head)
        self.assertIn(b"\r\nContent-Length: 43\r\n", head)
        self.assertIn(b"\r\nCache-Control: no-store\r\n", head)
        self.assertEqual(word, _WORD)
        self.assertEqual(self.broker.challenged[before:], [_PROOF])
        self.assertEqual(self.dispatched, [])

    def assert_upgrade_accepted(self):
        before = len(self.broker.served)
        reply = self.exchange(self.upgrade())
        [served] = self.broker.served[before:]
        self.assertTrue(reply.startswith(b"HTTP/1.1 101 Switching Protocols\r\n"))
        self.assertEqual(reply, served.reply)
        self.assertEqual(
            (served.origin, served.challenge, served.proof),
            (self.pair.manager.origin, _VALUE, _PROOF),
        )
        self.assertEqual(self.dispatched, [])

    def assert_no_broker_lookup(self, raw, **options):
        self.assertEqual(self.exchange(raw, **options), b"")
        self.assertEqual(self.lookups, 0)
        self.assertEqual(self.dispatched, [])

    def test_challenge_framing_is_only_routed_on_an_enabled_manager(self):
        def parse(role, *, enabled):
            site = SimpleNamespace(role=role, authority="a" * 32 + ".localhost:13456")
            site.origin = "http://" + site.authority
            self.pair = SimpleNamespace(manager=site)
            head = self.challenge(body=b"")[:-4]
            return ingress._head(head, site, terminal_enabled=enabled)

        operation, phases, _, size, *_ = parse(ports.Role.MANAGER, enabled=True)
        self.assertIs(operation, ingress.Operation.TERMINAL_CHALLENGE)
        self.assertEqual(phases, (ingress.Phase.MANAGER_READS,))
        self.assertEqual(size, 32)
        for role, enabled in ((ports.Role.NATIVE, True), (ports.Role.MANAGER, False)):
            with (
                self.subTest(role=role, enabled=enabled),
                self.assertRaises(ingress.IngressError),
            ):
                parse(role, enabled=enabled)

    def test_challenge_refuses_every_other_request_shape(self):
        with ExitStack() as stack:
            coordinator = self.listen(stack)
            path = ingress.terminal_wire.CHALLENGE_PATH
            bad = {
                "method": self.challenge(method=b"GET"),
                "query": self.challenge(path=path + b"?a=b"),
                "child path": self.challenge(path=path + b"/a"),
                "missing Origin": self.challenge(origin=None),
                "native Origin": self.challenge(origin=self.pair.native.origin),
                "null Origin": self.challenge(origin="null"),
                "cookie": self.challenge(headers=(b"Cookie: synthetic=1",)),
                "missing type": self.challenge(content_type=None),
                "form type": self.challenge(content_type=ingress._FORM),
                "missing length": self.challenge(length=None),
                "short length": self.challenge(length=b"31"),
                "long length": self.challenge(length=b"33"),
                "padded length": self.challenge(length=b"032"),
                "surplus": self.challenge(body=_PROOF + b"x"),
            }
            for case, raw in bad.items():
                with self.subTest(case=case):
                    self.assert_no_broker_lookup(raw)
            self.assertEqual(self.broker.challenged, [])
            self.assert_challenge_accepted()
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_challenge_needs_the_current_phase_and_an_open_peer(self):
        with ExitStack() as stack:
            coordinator = self.listen(stack)
            current = self.snapshot
            for case, snapshot in (
                ("phase", replace(current, phase=ingress.Phase.DOCUMENT_PROVED)),
                (
                    "listener",
                    replace(current, listening=replace(current.listening)),
                ),
                (
                    "record type",
                    SimpleNamespace(listening=current.listening, phase=current.phase),
                ),
            ):
                with self.subTest(case=case):
                    self.snapshot = snapshot
                    self.assert_no_broker_lookup(self.challenge())
            self.snapshot = current
            for case, act in (
                ("half-close", lambda peer: peer.shutdown(socket.SHUT_WR)),
                ("queued surplus", lambda peer: peer.sendall(b"x")),
            ):
                with self.subTest(case=case):
                    self.assert_no_broker_lookup(
                        self.challenge(), pause="on_phase", act=act
                    )
            self.assertEqual(self.broker.challenged, [])
            self.assert_challenge_accepted()
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_challenge_reply_is_only_an_exact_current_nonce(self):
        with ExitStack() as stack:
            coordinator = self.listen(stack)
            for nonce in (None, b"n" * 31, b"n" * 33, bytearray(32), "n" * 32):
                with self.subTest(nonce=type(nonce).__name__, size=len(nonce or "")):
                    self.broker.nonce = nonce
                    self.assertEqual(self.exchange(self.challenge()), b"")
            self.broker.nonce = _VALUE

            def refuse():
                raise ValueError("synthetic refusal")

            self.broker.on_challenge = refuse
            self.assertEqual(self.exchange(self.challenge()), b"")
            # Revoked while the broker minted the nonce.
            self.broker.on_challenge = self.replace_phase
            self.assertEqual(self.exchange(self.challenge()), b"")
            self.broker.on_challenge = None

            # Revoked before the broker was asked.
            asked = len(self.broker.challenged)
            self.on_lookup = self.replace_phase
            self.assertEqual(self.exchange(self.challenge()), b"")
            self.assertEqual(len(self.broker.challenged), asked)

            broker, self.broker = self.broker, None
            self.assertEqual(self.exchange(self.challenge()), b"")
            self.broker = broker
            self.assert_challenge_accepted()
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_upgrade_hands_the_parsed_request_to_the_broker(self):
        with ExitStack() as stack:
            coordinator = self.listen(stack)
            self.assert_upgrade_accepted()
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_upgrade_refuses_other_listeners_phases_and_requests(self):
        with ExitStack() as stack:
            coordinator = self.listen(stack)
            native = self.pair.native
            for case, raw, site in (
                ("native listener", self.upgrade(site=native), native),
                ("native Origin", self.upgrade(origin=native.origin), None),
                ("missing Origin", self.upgrade(origin=None), None),
                ("missing proof", self.upgrade(proof=False), None),
                ("cookie", self.upgrade(headers=(b"Cookie: synthetic=1",)), None),
            ):
                with self.subTest(case=case):
                    self.assert_no_broker_lookup(raw, site=site)
            current = self.snapshot
            for case, snapshot in (
                ("phase", replace(current, phase=ingress.Phase.DOCUMENT_PROVED)),
                (
                    "listener",
                    replace(current, listening=replace(current.listening)),
                ),
                (
                    "record type",
                    SimpleNamespace(listening=current.listening, phase=current.phase),
                ),
            ):
                with self.subTest(case=case):
                    self.snapshot = snapshot
                    self.assert_no_broker_lookup(self.upgrade())
            self.snapshot = current
            self.on_lookup = self.replace_phase
            self.assertEqual(self.exchange(self.upgrade()), b"")
            broker, self.broker = self.broker, None
            self.assertEqual(self.exchange(self.upgrade()), b"")
            self.broker = broker
            self.assertEqual(broker.served, [])
            self.assert_upgrade_accepted()
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_upgrade_refuses_surplus_bytes_and_a_closed_peer(self):
        with ExitStack() as stack:
            coordinator = self.listen(stack)
            surplus = lambda peer: peer.sendall(b"x")
            half_close = lambda peer: peer.shutdown(socket.SHUT_WR)
            self.assert_no_broker_lookup(self.upgrade() + b"x")
            for case, act in (("surplus", surplus), ("half-close", half_close)):
                with self.subTest(case=case, when="before the broker lookup"):
                    self.assert_no_broker_lookup(
                        self.upgrade(), pause="on_phase", act=act
                    )
            for case, act in (("surplus", surplus), ("half-close", half_close)):
                with self.subTest(case=case, when="during the broker lookup"):
                    reply = self.exchange(self.upgrade(), pause="on_lookup", act=act)
                    self.assertEqual(reply, b"")
                    self.assertEqual(self.broker.served, [])
            self.assert_upgrade_accepted()
            self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)

    def test_terminal_routes_require_a_broker_and_a_terminal_page(self):
        for case, options, enabled in (
            ("no broker", {"broker": False}, False),
            ("no terminal assets", {"terminal_assets": None}, False),
            ("no terminal mode", {"live_terminal": False}, False),
            ("workspace only", {"live_terminal": False, "workspace_only": True}, True),
        ):
            with self.subTest(case=case), ExitStack() as stack:
                coordinator = self.listen(stack, **options)
                if enabled:
                    self.assert_challenge_accepted()
                    self.assert_upgrade_accepted()
                else:
                    self.assert_no_broker_lookup(self.challenge())
                    self.assert_no_broker_lookup(self.upgrade())
                    self.assertEqual(self.broker.challenged, [])
                self.assertIs(coordinator.drain_review().verdict, DrainReview.VERIFIED)
            # A binding is one-shot; the next case needs its own original owner.
            self.owner = type(self.owner)(
                self.owner.box, self.path, self.data, guest_stop_token=self.token
            )
