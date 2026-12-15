"""Paired Sessions evidence and page protocol without any host or native process."""

import base64
from contextlib import contextmanager, ExitStack
from dataclasses import replace
import hmac
import json
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from oc_box import web_manager_document_reads as document
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_resident_sessions as native
from oc_box.web_studio_guest_binding import _ResidentLease
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner


_PROJECT = "/fixture/project"
_CURSOR = "opaque+native/=?&directory=elsewhere"


def word(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


def row(index):
    return {
        "id": f"ses_row_{index}",
        "projectID": "fixture",
        "location": {"directory": _PROJECT},
        "title": f"Fixture session {index}",
        "time": {"created": 1, "updated": 2},
    }


class PairedSessionPaginationTests(unittest.TestCase):
    def setUp(self):
        manager = SimpleNamespace(
            role=ingress.ports.Role.MANAGER,
            origin="http://manager.localhost:40001",
            authority="manager.localhost:40001",
        )
        identity = SimpleNamespace(
            endpoint="http://127.0.0.1:4096", version="2.4.1", native_pid=42
        )
        self.retire = []
        self.coord = SimpleNamespace(
            _listening=SimpleNamespace(
                prelisten=SimpleNamespace(
                    manager=manager,
                    native=SimpleNamespace(origin="http://native.localhost:40002"),
                ),
                _scope=identity,
            ),
            _manager=manager,
            _active=SimpleNamespace(registration=(manager, None, object())),
            _workers=SimpleNamespace(
                on_retirement=lambda _, done: self.retire.append(done) is None
            ),
            _scope_current=lambda **_: identity,
            _live=lambda: True,
        )
        source = SimpleNamespace(_coordinator=self.coord)
        owner = HeldResidentOwner(
            ready=SimpleNamespace(identity=identity),
            run=None,
            custody=None,
            _producer=SimpleNamespace(
                _proof=SimpleNamespace(data={"project": _PROJECT}),
                _reviewed_gateway=source,
            ),
        )
        lease = _ResidentLease(source, owner, identity)
        self.identity = identity
        self.native_reads = []
        self.drift = None
        self.borrow_retired = True
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(
            patch.object(document.owners, "_foreground", return_value=True)
        )
        stack.enter_context(patch.object(native, "_source_binding", return_value=lease))
        stack.enter_context(
            patch.object(native, "_borrow_paired", side_effect=self.borrow)
        )
        launch = SimpleNamespace(
            document=SimpleNamespace(response=object(), pairing=object())
        )
        self.reader = document._DocumentReads(
            owner,
            self.coord,
            lambda response: (
                launch.document.pairing
                if response is launch.document.response
                else None
            ),
            None,
            workspace_reads=True,
            browser_page=True,
        )
        self.key = b"f" * 32
        grant = self.reader.approve(
            launch,
            self.key,
            frozenset({document.Capability.SESSIONS}),
            confirm_local=lambda review, **_: review,
        )
        self.broker = self.reader.arm_session_actions(grant)

    @contextmanager
    def borrow(self, _, lease, session_id, *, deadline, live, use):
        self.assertIs(lease.identity, self.identity)
        self.assertEqual(session_id, "ses_catalog")
        self.assertLess(monotonic(), deadline)
        self.assertTrue(live())
        self.assertIs(use, self.coord._active.registration[2])
        yield (
            SimpleNamespace(directory=_PROJECT, _hidden=("private",), _get=self.fetch),
            live,
        )
        if not self.borrow_retired:
            raise native._TargetError()

    def fetch(self, target, limit, *, raw):
        self.assertTrue(raw)
        self.native_reads.append(target)
        if target == b"/api/info":
            result = {
                "version": self.identity.version,
                "pid": self.identity.native_pid,
                "urls": [self.identity.endpoint],
            }
        elif target == b"/api/location":
            result = {
                "directory": _PROJECT,
                "project": {
                    "id": "changed" if self.drift == "project" else "fixture",
                    "directory": _PROJECT,
                    "canonical": _PROJECT,
                },
            }
        else:
            path = urlsplit(target.decode("ascii"))
            self.assertEqual(path.path, "/api/session")
            fields = parse_qs(path.query)
            cursor = fields.pop("cursor", None)
            self.assertEqual(
                fields, {"directory": [_PROJECT], "order": ["desc"], "limit": ["50"]}
            )
            if cursor is None:
                result = {
                    "data": [row(i) for i in range(50)],
                    "cursor": {"next": _CURSOR},
                }
            else:
                self.assertEqual(cursor, [_CURSOR])
                child = {
                    **row(50),
                    "parentID": "ses_row_0",
                    "title": "/fixture/title",
                    "time": {"created": 1, "updated": 2, "archived": 3},
                    "private_metadata": "not projected",
                }
                result = {"data": [child], "cursor": {"next": None}}
                if self.drift == "foreign row":
                    child["location"] = {"directory": "/different/project"}
                elif self.drift == "duplicate":
                    result["data"] = [row(49)]
                elif self.drift == "cursor":
                    result["cursor"]["next"] = _CURSOR
                elif self.drift == "missing next":
                    result["cursor"] = {}
                elif self.drift == "moved parent":
                    child["parentID"] = "ses_outside"
        data = json.dumps(result).encode("ascii")
        self.assertLessEqual(len(data), limit)
        return data

    def dispatch(self, route, body=b"", *, retire=True):
        manager = self.coord._manager
        path = (
            ingress.READ_PROOF_PREFIX if body else ingress.READ_CHALLENGE_PREFIX
        ) + route
        head = b"POST " + path + b" HTTP/1.1\r\nHost: " + manager.authority.encode()
        head += b"\r\nOrigin: " + manager.origin.encode()
        if body:
            head += (
                b"\r\nContent-Type: "
                + ingress._FORM
                + b"\r\nContent-Length: "
                + str(len(body)).encode()
            )
        op, _, names, size, origin, _, query, _ = ingress._head(
            head, manager, manager_reads=True
        )
        self.assertEqual(size, len(body))
        replies = []
        exchange = ingress._RequestExchange(
            snapshot=self.reader._snapshot,
            identity=object(),
            deadline=monotonic() + 5,
            local=lambda _: True,
            current=lambda _: True,
            current_after_phase=lambda *_: True,
            _write_pair_reply=None,
            _write_mount_reply=None,
            _write_stock_reply=None,
            _event_alive=None,
            _event_current=None,
            _write_event=None,
            _write_read_nonce=lambda _, nonce, __: replies.append(nonce) is None,
            _write_read_result=lambda _, __, data, ___: (
                replies.append(json.loads(data)) is None
            ),
            _write_bootstrap=None,
        )
        request = ingress.Request(
            op,
            manager.role,
            origin.decode("ascii") if origin is not None else None,
            ingress._form(body, names) if body else (),
            exchange,
            read_query=query,
        )
        self.coord._active.exchange = exchange
        self.reader.dispatch(request)
        if retire:
            self.finish()
        self.assertLessEqual(len(replies), 1)
        return replies[0] if replies else None

    def finish(self):
        while self.retire:
            self.assertTrue(self.retire.pop(0)(True))

    def proof(self, route, nonce, view=b"", *, retire=True):
        tag = hmac.digest(
            self.key,
            b"oc-box/studio-manager/read-proof/v1\0" + route + b"\0" + nonce + view,
            "sha256",
        )
        return self.dispatch(
            route, b"challenge=" + word(nonce) + b"&proof=" + word(tag), retire=retire
        )

    def read(self, route, view=b"", *, retire=True):
        nonce = self.dispatch(route)
        self.assertIsNotNone(nonce, route)
        return nonce, self.proof(route, nonce, view, retire=retire)

    def test_complete_scoped_catalog_and_steps_retire_before_offering_exact_mutations(
        self,
    ):
        self.drift = "moved parent"
        self.assertIsNone(self.dispatch(b"sessions"))
        self.assertEqual(self.read(b"approval")[1], {"capabilities": ["sessions"]})
        self.assertIsNone(self.dispatch(b"sessions/older"))
        original, page = self.read(b"sessions", retire=False)
        self.assertEqual(
            (page["page"], page["total"], len(page["sessions"])), (0, 51, 16)
        )
        self.assertEqual(page["view"], word(original).decode("ascii"))
        self.assertIsNone(self.reader._session_view)
        self.assertIsNone(self.broker._catalog)
        self.finish()
        self.assertEqual(self.broker._catalog.rows[0].session_id, "ses_row_0")
        self.assertIsNone(self.dispatch(b"sessions/newer"))
        self.assertEqual(
            len(
                [
                    target
                    for target in self.native_reads
                    if target.startswith(b"/api/session?")
                ]
            ),
            2,
        )

        view = original
        for index in range(1, 4):
            view, page = self.read(b"sessions/older", view, retire=False)
            self.assertIsNone(self.broker._catalog)  # Previous view choices retired.
            self.assertEqual((page["page"], page["total"]), (index, 51))
            self.finish()
            self.assertEqual(self.broker._catalog.nonce, view)
            self.assertEqual(
                [choice.session_id for choice in self.broker._catalog.rows],
                [row["id"] for row in page["sessions"]],
            )
        self.assertEqual(
            page["sessions"][-1],
            {
                "id": "ses_row_50",
                "title": "ses_row_50",
                "child": True,
                "archived": True,
                "parent": None,
            },
        )
        self.assertNotIn(_CURSOR, str(page))
        self.assertIsNone(self.dispatch(b"sessions/older"))
        _, page = self.read(b"sessions/newer", view)
        self.assertEqual(page["page"], 2)
        self.assertEqual(
            len(
                [
                    target
                    for target in self.native_reads
                    if target.startswith(b"/api/session?")
                ]
            ),
            2,
        )

    def test_stale_view_proof_does_not_read_native_or_fall_back(self):
        self.read(b"approval")
        original, _ = self.read(b"sessions")
        older, _ = self.read(b"sessions/older", original)
        before = self.native_reads.copy()
        self.assertIsNone(self.proof(b"sessions/older", older, original))
        self.assertEqual(self.broker._catalog.nonce, older)
        newer = self.dispatch(b"sessions/newer")
        self.assertIsNotNone(newer)
        self.assertIsNone(self.proof(b"sessions/newer", newer, original))
        self.assertEqual(self.native_reads, before)
        self.assertTrue(self.reader._closed.is_set())
        self.assertIsNone(self.broker._catalog)

    def test_project_drift_during_step_drops_catalog_without_native_list_retry(self):
        self.read(b"approval")
        original, _ = self.read(b"sessions")
        self.drift = "project"
        before = len(self.native_reads)
        self.assertIsNone(self.read(b"sessions/older", original)[1])
        self.assertEqual(self.native_reads[before:], [b"/api/info", b"/api/location"])
        self.assertIsNone(self.reader._session_view)
        self.assertIsNone(self.dispatch(b"sessions"))

    def test_expired_grant_releases_no_page_and_does_not_read_native(self):
        self.read(b"approval")
        self.read(b"sessions")
        before = len(self.native_reads)
        self.reader._grant = replace(self.reader._grant, expires_at=monotonic() - 1)
        self.assertIsNone(self.dispatch(b"sessions/older"))
        self.assertEqual(len(self.native_reads), before)
        self.assertIsNone(self.reader._session_view)

    def assert_inventory_refused(self, defect):
        self.read(b"approval")
        self.drift = defect
        self.assertIsNone(self.read(b"sessions")[1])
        self.assertIsNone(self.reader._session_view)
        self.assertIsNone(self.dispatch(b"sessions/older"))
        self.assertIsNone(self.broker._catalog)

    def test_foreign_second_page_refuses_without_even_a_recent_page(self):
        self.assert_inventory_refused("foreign row")

    def test_duplicate_row_refuses_without_partial_data(self):
        self.assert_inventory_refused("duplicate")

    def test_repeated_cursor_refuses_without_partial_data(self):
        self.assert_inventory_refused("cursor")

    def test_missing_cursor_completion_refuses_without_partial_data(self):
        self.assert_inventory_refused("missing next")

    def test_same_workspace_parent_can_be_named(self):
        self.read(b"approval")
        view, _ = self.read(b"sessions")
        for _ in range(3):
            view, page = self.read(b"sessions/older", view)
        self.assertEqual(page["sessions"][-1]["parent"], "ses_row_0")

    def test_unverified_carrier_retirement_releases_no_page(self):
        self.read(b"approval")
        self.borrow_retired = False
        self.assertIsNone(self.read(b"sessions")[1])
        self.assertIsNone(self.reader._session_view)

    def test_page_routes_refuse_offsets_and_native_cursors(self):
        for target in (
            b"sessions/2",
            b"sessions/older?cursor=secret",
            b"sessions/older/",
        ):
            with self.subTest(target=target), self.assertRaises(ingress.IngressError):
                self.dispatch(target)
