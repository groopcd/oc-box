"""Synthetic producer cases; no browser, native process, or durable state."""

import base64
from threading import Event, Thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_resident_sessions as native
from oc_box import web_manager_session_proposals as proposals
from oc_box import web_manager_tree_preflight as tree


_NONCE = b"c" * 32
_READ_KEY = b"k" * 32
_TREE_KEY = proposals._tree_mac(_READ_KEY, b"key")
_WORD = b"i\x01" + bytes(30)


def _encoded(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


class Fixture:
    def __init__(self):
        manager = self.manager = SimpleNamespace(
            role=ingress.ports.Role.MANAGER,
            origin="http://manager.localhost:40001",
            authority="manager.localhost:40001",
        )
        self.deadline = monotonic() + 10
        self.source = object()
        self.writes, self.replies, self.errors = [], [], []
        self.admitted, self.disconnected, self.finished = Event(), Event(), Event()
        self.peeks = 0
        self.owner_live = True
        identity = SimpleNamespace(workspace_id="a" * 32)
        self.rows = tuple(
            native._CatalogChoice(identity, session, ("project",), False, b"r" * 32)
            for session in ("ses_first", "ses_second")
        )
        self.scope = tree.TreeScopeReview(
            identity, "project", "/fixture/project", self.rows[1].session_id
        )
        self.observation = tree.TreeObservation(
            identity,
            (
                tree.TreeMember(
                    "ses_second", None, "project", "/fixture/project", False
                ),
                tree.TreeMember(
                    "ses_descendant", "ses_second", "project", "/fixture/project", True
                ),
            ),
        )
        self.coord = SimpleNamespace(
            _manager=manager,
            _active=SimpleNamespace(registration=(manager, None, object())),
            _live=lambda: self.owner_live,
        )
        self.document = document = SimpleNamespace(
            _owner=SimpleNamespace(
                _producer=SimpleNamespace(_reviewed_gateway=self.source)
            ),
            _coordinator=self.coord,
            _snapshot=object(),
            _closed=Event(),
            _observe_grant=lambda *_args, **_kw: self.owner_live,
        )
        self.grant = SimpleNamespace(
            scope=SimpleNamespace(manager_origin=manager.origin),
            expires_at=self.deadline,
        )
        self.broker = proposals.SessionProposals(document, self.grant, _READ_KEY)
        self.terminal = SimpleNamespace(
            discard_typeahead=lambda: None,
            write=lambda text, **_: self.writes.append(text),
            line=lambda **_: b"INSPECT TREE\n",
        )

    def request(self, word=_WORD, *, key=_TREE_KEY, nonce=_NONCE, stage=b"inspect"):
        manager = self.manager
        exchange = ingress._RequestExchange(
            self.document._snapshot,
            object(),
            self.deadline,
            lambda _: True,
            lambda _: True,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            _tree_alive=self.tree_alive,
            _write_tree_result=lambda _, body, __: self.replies.append(body) is None,
        )
        self.coord._active.exchange = exchange
        body = (
            b"catalog="
            + _encoded(nonce)
            + b"&word="
            + _encoded(word)
            + b"&proof="
            + _encoded(proposals._tree_mac(key, stage, nonce + word))
        )
        line = (
            b"POST "
            + ingress.SESSION_TREE_INSPECT_PATH
            + b" HTTP/1.1\r\nHost: "
            + manager.authority.encode()
            + b"\r\nOrigin: "
            + manager.origin.encode()
            + b"\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "
            + str(len(body)).encode("ascii")
        )
        operation, _, names, _, *_ = ingress._head(line, manager, manager_reads=True)
        return ingress.Request(
            operation,
            manager.role,
            manager.origin,
            ingress._form(body, names),
            exchange,
        )

    def tree_alive(self, request, _deadline):
        self.peeks += 1
        if self.peeks >= 2:
            self.admitted.set()
        return self.owner_live and not self.disconnected.is_set()

    def offer(self, nonce=_NONCE):
        self.broker.offer_catalog(nonce, self.rows, deadline=self.deadline)

    def service(self):
        self.broker.service(self.terminal, held=lambda: self.owner_live)

    def start(self):
        request = self.request()

        def dispatch():
            try:
                self.broker.dispatch(request)
            except BaseException as exc:
                self.errors.append(exc)
            finally:
                self.finished.set()

        worker = Thread(target=dispatch)
        worker.start()
        return worker

    def expected(self, status):
        return status + _encoded(
            proposals._tree_mac(_TREE_KEY, b"result", status + _NONCE + _WORD)
        )


class TreeProposalTests(unittest.TestCase):
    def test_requires_exact_signed_offer_word_and_tree_domain(self):
        f = Fixture()
        f.broker.dispatch(f.request())
        f.offer()
        for kwargs in (
            {"key": proposals._mac(_READ_KEY, b"key")},
            {"stage": b"result"},
            {"nonce": b"o" * 32},
            {"word": b"i\x02" + bytes(30)},
            {"word": b"i\x01" + bytes(29) + b"x"},
            {"word": b"a\x01" + bytes(30)},
        ):
            f.broker.dispatch(f.request(**kwargs))
        self.assertIsNone(f.broker._tree)
        self.assertFalse(f.broker._catalog.spent)
        self.assertEqual(f.replies, [])
        self.assertEqual(f.writes, [])

    def test_host_confirmation_presents_only_retired_tree_and_fixed_browser_result(
        self,
    ):
        for outcome in ("shown", "declined", "unverified-borrow"):
            with self.subTest(outcome=outcome):
                f = Fixture()
                f.offer()
                borrows = []
                if outcome == "declined":
                    f.terminal.line = lambda **_: b"\n"

                def inspect(source, choice, *, confirm_local, current_choice, deadline):
                    self.assertIs(source, f.source)
                    self.assertIs(choice, f.rows[1])
                    self.assertIs(current_choice(), choice)
                    approved = confirm_local(
                        f.scope, deadline=deadline, cancelled=lambda: False
                    )
                    self.assertEqual(f.replies, [])
                    if approved is f.scope:
                        borrows.append(choice)
                        if outcome == "shown":
                            return f.observation

                worker = f.start()
                try:
                    self.assertTrue(f.admitted.wait(2))
                    with (
                        patch.object(
                            proposals.owners, "_foreground", return_value=True
                        ),
                        patch.object(tree, "inspect_tree", side_effect=inspect),
                        patch.object(native, "review_archive") as mutate,
                    ):
                        f.service()
                        mutate.assert_not_called()
                    self.assertTrue(f.finished.wait(2))
                    self.assertEqual(f.errors, [])
                    self.assertEqual(
                        borrows, [] if outcome == "declined" else [f.rows[1]]
                    )
                    self.assertEqual(
                        f.replies, [f.expected(b"s" if outcome == "shown" else b"n")]
                    )
                    self.assertNotIn(b"ses_descendant", f.replies[0])
                    prompt = "".join(f.writes)
                    self.assertIn("Type INSPECT TREE", prompt)
                    self.assertEqual("ses_descendant" in prompt, outcome == "shown")
                    self.assertTrue(f.broker._catalog.spent)
                finally:
                    f.broker.close()
                    worker.join(2)
                    self.assertFalse(worker.is_alive())
                f.broker.dispatch(f.request())
                self.assertEqual(len(f.replies), 1)

    def test_page_peer_or_owner_loss_retires_authority_before_host_output(self):
        for loss in ("page", "peer", "owner"):
            with self.subTest(loss=loss):
                f = Fixture()
                f.offer()

                def inspect(source, choice, *, confirm_local, current_choice, deadline):
                    self.assertIs(
                        confirm_local(
                            f.scope, deadline=deadline, cancelled=lambda: False
                        ),
                        f.scope,
                    )
                    if loss == "page":
                        f.broker.invalidate_catalog()
                        f.offer(b"n" * 32)
                    elif loss == "peer":
                        f.disconnected.set()
                    else:
                        f.owner_live = False
                    self.assertTrue(f.finished.wait(2))
                    self.assertIsNone(current_choice())
                    return f.observation  # Late data cannot display a tree.

                worker = f.start()
                try:
                    self.assertTrue(f.admitted.wait(2))
                    with (
                        patch.object(
                            proposals.owners, "_foreground", return_value=True
                        ),
                        patch.object(tree, "inspect_tree", side_effect=inspect),
                    ):
                        f.service()
                    self.assertEqual(f.errors, [])
                    self.assertEqual(f.replies, [])
                    self.assertNotIn("ses_descendant", "".join(f.writes))
                finally:
                    f.broker.close()
                    worker.join(2)
                    self.assertFalse(worker.is_alive())
