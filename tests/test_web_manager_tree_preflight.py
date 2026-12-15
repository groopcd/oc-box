"""Synthetic wire cases for the unserved original-resident tree inspection."""

from dataclasses import replace
import json
import os
from threading import current_thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import PropertyMock, patch
from urllib.parse import parse_qs, urlsplit

from oc_box import tui_sessions
from oc_box import web_manager_native_pair as paired
from oc_box import web_manager_resident_sessions as resident
from oc_box import web_manager_stock_session as stock
from oc_box import web_manager_tree_preflight as preflight
from oc_box.web_studio_guest_prepared_profile import NativeSendReview


_DIR = "/fixture/project"
_PROJECT = "project_fixture"
_ROOT, _CHILD, _LEAF = "ses_root", "ses_child", "ses_leaf"
_CHAT, _FORK, _OTHER = "ses_chat", "ses_fork", "ses_other"
_NEXT, _LAST = "native+cursor?&directory=elsewhere", "final/cursor"


def _session(ident, **fields):
    return {
        "id": ident,
        "projectID": _PROJECT,
        "location": {"directory": _DIR},
        "time": {"created": 1, "updated": 2},
        **fields,
    }


def _page(rows, following=None):
    return {"data": rows, "cursor": {"next": following}}


class TreePreflightTests(unittest.TestCase):
    def setUp(self):
        self.identity = identity = resident.GuestOwnerIdentity(
            "a" * 32,
            "generation",
            "b" * 64,
            "started",
            "http://127.0.0.1:8123",
            42,
            "2.4.1",
        )
        self.source = source = paired.OriginalPairTransport.__new__(
            paired.OriginalPairTransport
        )
        source._allocation = SimpleNamespace(_foreground=current_thread())
        source._pair = object()
        source._listening = SimpleNamespace(_scope=identity, prelisten=source._pair)
        source._coordinator = SimpleNamespace(
            _listening=source._listening,
            _started=True,
            _owns=lambda: True,
            _live=lambda: not self.fenced,
            _scope_current=lambda **_: not self.fenced,
            fence=self.fence,
        )
        source._owner = resident.HeldResidentOwner(
            ready=SimpleNamespace(identity=identity, password="synthetic-native-auth"),
            run=None,
            custody=SimpleNamespace(_scope=SimpleNamespace(workdir=_DIR)),
        )
        self.lease = source._resident_lease = resident.bindings._ResidentLease(
            source, source._owner, identity
        )
        source._resident_ready = identity
        source._mint_count = source._send_observer = None
        source._selected = stock.selected_session(
            "http://native.localhost:40001", _CHAT, _DIR
        )
        source._selected_project = _PROJECT
        self.rows = {
            _ROOT: _session(_ROOT),
            _CHILD: _session(_CHILD, parentID=_ROOT),
            _LEAF: _session(
                _LEAF, parentID=_CHILD, time={"created": 1, "updated": 2, "archived": 3}
            ),
            _CHAT: _session(_CHAT),
            _FORK: _session(_FORK, fork={"sessionID": _ROOT}),
            _OTHER: _session(_OTHER, location={"directory": "/fixture/elsewhere"}),
        }
        self.project = resident.web_history._manager_location(self.location(), _DIR)
        self.choice = resident._CatalogChoice(
            identity,
            _ROOT,
            self.project,
            False,
            resident._revision(tui_sessions.normalize_session(self.rows[_ROOT])),
        )
        self.reviews, self.calls, self.borrows, self.retired = [], [], [], []
        self.walks = 0
        self.fenced = self.drift = self.omit_child = False
        self.confirm_retirement = True
        for context in (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(
                resident.HeldResidentOwner,
                "_control_withheld",
                lambda owner: owner is source._owner and not self.fenced,
            ),
            patch.object(paired.duplex, "_DuplexProcess", side_effect=self.borrow),
        ):
            context.start()
            self.addCleanup(context.stop)

    def fence(self):
        self.fenced = True

    def location(self):
        return {
            "directory": _DIR,
            "project": {"id": _PROJECT, "directory": _DIR, "canonical": _DIR},
        }

    def approve(self, review, *, cancelled, deadline):
        self.assertFalse(cancelled())
        self.assertLess(monotonic(), deadline)
        self.assertFalse(self.borrows)
        self.assertIs(review.identity, self.identity)
        self.assertEqual(
            (review.project_id, review.directory, review.session_id),
            (_PROJECT, _DIR, _ROOT),
        )
        self.assertIn("all directories", review.warning)
        self.reviews.append(review)
        return review

    def inspect(self, *, confirm=None, selected=None):
        return preflight.inspect_tree(
            self.source,
            self.choice,
            confirm_local=self.approve if confirm is None else confirm,
            current_choice=(lambda: self.choice) if selected is None else selected,
            deadline=monotonic() + 10,
        )

    def borrow(self):
        test = self

        class Borrow:
            _native_identity = test.identity
            _native_borrow_available = True
            ended = False
            _queued_data = _rx_credit = _header = _input = reply = None

            def start(self, lease, *, deadline, current, running):
                test.assertIs(lease, test.lease)
                counted = test.source._mint_count or test.source._send_observer
                test.assertIs(counted.process, self)
                test.assertTrue(current(deadline) and running())
                test.borrows.append(self)
                return self

            def open(self):
                test.assertTrue(self._native_borrow_available)
                self._native_borrow_available = False

            def send(self, raw):
                test.assertFalse(self._native_borrow_available)
                head, separator, body = raw.partition(b"\r\n\r\n")
                method, path, version = head.split(b"\r\n")[0].split(b" ")
                test.calls.append((self, method, path))
                test.assertEqual(
                    (method, version, separator, body),
                    (b"GET", b"HTTP/1.1", b"\r\n\r\n", b""),
                )
                test.assertIn(b"\r\nAuthorization: Basic ", head)
                if path == (
                    b"/api/event?types=session.inbox.enqueued"
                    b"&types=session.execution.succeeded"
                ):
                    test.assertIn(b"\r\nAccept: text/event-stream\r\n", head)
                    return True
                payload = json.dumps(test.answer(path.decode("ascii"))).encode("ascii")
                self.reply = (
                    b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n"
                    b"Content-Type: application/json\r\nContent-Length: "
                    + str(len(payload)).encode("ascii")
                    + b"\r\n\r\n"
                    + payload
                )
                return True

            def receive(self):
                return self.reply

            def consumed(self):
                self.reply = None

            def advance(self, *, milliseconds):
                pass

            def retire(self):
                counted = test.source._mint_count or test.source._send_observer
                test.assertIs(counted.process, self)
                test.retired.append(self)
                return test.confirm_retirement

        return Borrow()

    def answer(self, target):
        uri = urlsplit(target)
        path, query = uri.path, parse_qs(uri.query)
        if path == "/api/info":
            return {"version": "2.4.1", "pid": 42, "urls": [self.identity.endpoint]}
        if path == "/api/location":
            return self.location()
        if path == "/api/session":
            cursor = query.pop("cursor", [None])[0]
            parent = query.pop("parentID", [None])[0]
            self.assertEqual(query, {"order": ["asc"], "limit": ["50"]})
            if parent == _ROOT and not self.omit_child:
                # Even an empty direct-child page with a cursor is not a leaf.
                return (
                    _page([], _NEXT) if cursor is None else _page([self.rows[_CHILD]])
                )
            if parent is not None:
                self.assertIsNone(cursor)
                return _page([self.rows[_LEAF]] if parent == _CHILD else [])
            if cursor is None:
                self.walks += 1
                if self.drift and self.walks == 2:
                    self.rows[_LEAF]["metadata"] = {"private": "concurrent revision"}
                return _page([self.rows[k] for k in (_ROOT, _CHAT, _FORK)], _NEXT)
            if cursor == _NEXT:
                return _page([], _LAST)
            self.assertEqual(cursor, _LAST)
            return _page([self.rows[k] for k in (_CHILD, _LEAF, _OTHER)])
        if path == "/api/session/active":
            return {"data": {}}
        if path == "/api/experimental/job":
            return {"data": []}
        for ident in (_ROOT, _CHILD, _LEAF):
            route = "/api/session/" + ident
            if path == route:
                return {"data": self.rows[ident]}
            if path == route + "/inbox":
                return {"data": []}
            if path == f"/api/experimental/session/{ident}/terminal":
                return {
                    "data": [
                        {"id": "pty_exited", "sessionID": ident, "status": "exited"}
                    ]
                    if ident == _LEAF
                    else []
                }
        self.fail(f"Unexpected synthetic read: {target}")

    def assert_one_get_only_borrow(self):
        self.assertEqual(len(self.borrows), 1)
        self.assertEqual(self.borrows, self.retired)
        self.assertTrue(self.calls)
        self.assertEqual(
            {(peer, method) for peer, method, _ in self.calls},
            {(self.borrows[0], b"GET")},
        )

    def test_exact_send_observer_counts_for_drain_without_blocking_the_send_lane(self):
        source = self.source
        source._workspace_only = True
        review = source._native_send_review = source._native_send_ready = (
            NativeSendReview(_CHAT, "fixture", "reviewed")
        )
        options = dict(deadline=monotonic() + 4, live=lambda: True, use=None)
        with patch.object(
            resident.HeldResidentOwner,
            "native_send_review",
            new_callable=PropertyMock,
            return_value=review,
        ):
            with self.assertRaises(resident._TargetError):
                with resident._borrow_paired(
                    source, self.lease, _OTHER, observe_reviewed_send=True, **options
                ):
                    self.fail("A foreign root borrowed the reviewed observer.")
            with resident._borrow_paired(
                source, self.lease, _CHAT, observe_reviewed_send=True, **options
            ) as (peer, _):
                self.assertTrue(source.reviewed_send_ready())
                self.assertFalse(source.mint_retired)
                self.assertIsNone(source._mint_count)
                for observe in (False, True):
                    with self.assertRaises(resident._TargetError):
                        with resident._borrow_paired(
                            source,
                            self.lease,
                            _CHAT,
                            observe_reviewed_send=observe,
                            **options,
                        ):
                            self.fail("An overlapping foreground relay borrowed.")
                with self.assertRaises(resident._TargetError):
                    peer._get(b"/api/session/ses_other")
                with self.assertRaises(resident._TargetError):
                    peer.set_archived(
                        True, before_send=lambda: self.fail("An observer mutated.")
                    )
                self.assertEqual(peer._get(b"/api/location"), self.location())
                peer._start_send_events()
                with self.assertRaises(resident._TargetError):
                    peer._start_send_events()
                with self.assertRaises(resident._TargetError):
                    peer._get(b"/api/location")
            self.assertTrue(source.mint_retired)
            self.assert_one_get_only_borrow()

            self.confirm_retirement = False
            with self.assertRaises(resident._TargetError):
                with resident._borrow_paired(
                    source, self.lease, _CHAT, observe_reviewed_send=True, **options
                ):
                    pass
            self.assertTrue(self.fenced)
            self.assertFalse(source.mint_retired)
            self.assertIsNotNone(source._send_observer)

    def test_exact_tree_after_two_exhausted_walks_and_retirement(self):
        observed = self.inspect()
        self.assertIsNotNone(observed)
        self.assertIs(observed.identity, self.identity)
        self.assertEqual(
            observed.members,
            tuple(
                preflight.TreeMember(ident, parent, _PROJECT, _DIR, archived)
                for ident, parent, archived in (
                    (_ROOT, None, False),
                    (_CHILD, _ROOT, False),
                    (_LEAF, _CHILD, True),
                )
            ),
        )
        self.assertEqual(self.walks, 2)
        self.assertTrue(self.source.mint_retired)
        self.assert_one_get_only_borrow()
        targets = [urlsplit(target.decode("ascii")) for _, _, target in self.calls]
        self.assertEqual(
            [
                parent
                for target in targets
                if target.path == "/api/session"
                and "cursor" not in parse_qs(target.query)
                for parent in parse_qs(target.query).get("parentID", [])
            ],
            [_ROOT, _CHILD, _LEAF],
        )
        paths = [target.path for target in targets]
        for ident in (_ROOT, _CHILD, _LEAF):
            self.assertIn(f"/api/session/{ident}/inbox", paths)
            self.assertIn(f"/api/experimental/session/{ident}/terminal", paths)
        self.assertEqual(paths.count("/api/session/active"), 2)
        self.assertEqual(paths.count("/api/experimental/job"), 2)

    def test_stock_empty_terminal_page_exhausts_inventory(self):
        responses = iter((_page([self.rows[_ROOT]], _NEXT), {"data": [], "cursor": {}}))
        paths = []

        def get(path, limit, *, raw):
            self.assertTrue(raw)
            paths.append(urlsplit(path.decode("ascii")))
            payload = json.dumps(next(responses)).encode("ascii")
            self.assertLessEqual(len(payload), limit)
            return payload

        rows = preflight._Read(SimpleNamespace(_get=get, _hidden=())).inventory()
        self.assertEqual(list(rows), [_ROOT])
        self.assertEqual([url.path for url in paths], ["/api/session", "/api/session"])
        self.assertNotIn("cursor", parse_qs(paths[0].query))
        self.assertEqual(parse_qs(paths[1].query)["cursor"], [_NEXT])

    def test_foreign_descendant_refuses_before_any_member_read(self):
        for foreign in ("directory", "project"):
            with self.subTest(foreign=foreign):
                self.rows[_LEAF] = (
                    _session(
                        _LEAF,
                        parentID=_CHILD,
                        location={"directory": "/fixture/elsewhere"},
                    )
                    if foreign == "directory"
                    else _session(_LEAF, parentID=_CHILD, projectID="project_foreign")
                )
                self.assertIsNone(self.inspect())
                self.assertEqual(self.walks, 1)
                paths = [
                    urlsplit(target.decode("ascii")).path for _, _, target in self.calls
                ]
                self.assertEqual(
                    paths, ["/api/info", "/api/location"] + ["/api/session"] * 3
                )
                self.assert_one_get_only_borrow()
                self.calls.clear()
                self.borrows.clear()
                self.retired.clear()
                self.walks = 0

    def test_native_revision_drift_refuses_without_replay(self):
        self.drift = True
        self.assertIsNone(self.inspect())
        self.assertEqual(self.walks, 2)
        self.assert_one_get_only_borrow()
        old_review = self.reviews[0]
        self.assertIsNone(self.inspect(confirm=lambda *_args, **_kw: old_review))
        self.assertEqual(self.walks, 2)
        self.assert_one_get_only_borrow()

    def test_child_view_disagreement_refuses_before_member_detail(self):
        self.omit_child = True
        self.assertIsNone(self.inspect())
        self.assertEqual(self.walks, 1)
        self.assertNotIn(
            b"/api/session/" + _ROOT.encode(), [path for _, _, path in self.calls]
        )
        self.assert_one_get_only_borrow()

    def test_copied_approval_and_replaced_choice_cannot_start_a_borrow(self):
        self.assertIsNone(self.inspect(confirm=lambda review, **_: replace(review)))
        self.assertIsNone(self.inspect(selected=lambda: replace(self.choice)))
        self.assertEqual(self.borrows, [])
        self.assertEqual(self.calls, [])

    def test_unconfirmed_retirement_withholds_result_and_fences_same_source(self):
        self.confirm_retirement = False
        self.assertIsNone(self.inspect())
        self.assertEqual(self.walks, 2)
        self.assertTrue(self.fenced and not self.source.mint_retired)
        self.assertIsNone(self.inspect())
        self.assert_one_get_only_borrow()
