from contextlib import contextmanager
import base64
import json
from threading import Event, current_thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import tui_sessions
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_native_pair as paired
from oc_box import web_manager_operations as ops
from oc_box import web_manager_resident_sessions as resident
from oc_box import web_manager_session_proposals as proposals
from oc_box import web_studio_attach as attach
from test_tui_delete_notifications import NativeStore
from test_tui_sessions import session

WORKSPACE = "a" * 32
DIRECTORY = "/synthetic-project"
ROOT = "ses_root"
CHILD = "ses_child"
RUNNING = {"type": "running"}
ARCHIVE = ops.Operation.SESSION_ARCHIVE
UNARCHIVE = ops.Operation.SESSION_UNARCHIVE
DELETE = ops.Operation.SESSION_DELETE_TREE


class PairedArchiveEffectTests(unittest.TestCase):
    def test_exact_paired_archive_and_unarchive_readback_and_no_replay(self):
        identity = SimpleNamespace(endpoint="http://127.0.0.1:8123", version="2.4.1")
        route = f"/api/session/{ROOT}".encode()
        row = session(ROOT, DIRECTORY)
        detected = {
            "directory": DIRECTORY,
            "project": {
                "id": row["projectID"],
                "directory": DIRECTORY,
                "canonical": DIRECTORY,
            },
        }
        project = resident.web_history._manager_location(detected, DIRECTORY)
        owner = attach.AttachedStudioOwner.__new__(attach.AttachedStudioOwner)
        owner._identity = identity
        owner._ready = SimpleNamespace(password="synthetic-native-auth")
        owner._retired, owner._control_socket, owner._live_owner = False, None, None
        owner.data, owner.stop_token = {}, object()
        owner.owner = SimpleNamespace(
            path=object(),
            box=SimpleNamespace(container_project=lambda _data: DIRECTORY),
        )
        source = paired.OriginalPairTransport.__new__(paired.OriginalPairTransport)
        source._owner = owner
        source._allocation = SimpleNamespace(_foreground=current_thread())
        source._pair = object()
        source._listening = SimpleNamespace(_scope=identity, prelisten=source._pair)
        source._coordinator = SimpleNamespace(
            _listening=source._listening,
            _started=True,
            _owns=lambda: True,
            _live=lambda: True,
            _scope_current=lambda **_: True,
            fence=lambda: self.fail("A retired borrow was fenced."),
        )
        binding = source._attached_scope = paired._Scope(owner, identity)
        source._mint_count = source._send_observer = None
        requests, writes = [], []
        stop, wrong_readback = False, False
        held = False
        test = self

        class Borrow:
            _native_identity = identity
            _native_borrow_available = True
            ended = False
            _queued_data = _rx_credit = _header = _input = reply = None

            def start(self, bound, *, deadline, current):
                test.assertIs(source._mint_count.process, self)
                test.assertIs(bound, binding)
                test.assertTrue(current(deadline))
                return self

            def open(self):
                test.assertTrue(self._native_borrow_available)
                self._native_borrow_available = False

            def send(self, raw):
                test.assertFalse(self._native_borrow_available)
                head, _, body = raw.partition(b"\r\n\r\n")
                method, path, _ = head.split(b"\r\n")[0].split(b" ")
                requests.append((self, method, path))
                test.assertIn(b"\r\nAuthorization: Basic ", head)
                if method == b"PATCH":
                    test.assertTrue(held and not stop)
                    test.assertEqual(path, route)
                    archive = json.loads(body)["archived"]
                    test.assertIn(body, (b'{"archived":true}', b'{"archived":false}'))
                    writes.append(archive)
                    row["time"]["updated"] += 1
                    if archive:
                        row["time"]["archived"] = row["time"]["updated"]
                    else:
                        row["time"].pop("archived")
                    if wrong_readback:
                        row["title"] = "Concurrent revision"
                    self.reply = (
                        b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"
                    )
                else:
                    test.assertEqual(method, b"GET")
                    test.assertFalse(body)
                    data = json.dumps(
                        {
                            b"/api/location": detected,
                            b"/api/session/active": {"data": {}},
                            b"/api/experimental/job": {"data": []},
                            route + b"/inbox": {"data": []},
                            route: {"data": row},
                        }[path]
                    ).encode()
                    self.reply = (
                        b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n"
                        b"Content-Type: application/json\r\nContent-Length: "
                        + str(len(data)).encode()
                        + b"\r\n\r\n"
                        + data
                    )
                return True

            def receive(self):
                return self.reply

            def consumed(self):
                self.reply = None

            def advance(self, *, milliseconds):
                pass

            def retire(self):
                test.assertIs(source._mint_count.process, self)
                return True

        @contextmanager
        def admission(path, *, timeout):
            nonlocal held
            self.assertIs(path, owner.owner.path)
            self.assertFalse(held)
            held = True
            try:
                yield
            finally:
                held = False

        def unchanged(path, baseline):
            self.assertIs(path, owner.owner.path)
            self.assertIs(baseline, owner.stop_token)
            return not stop

        def selection():
            listed = tui_sessions.normalize_session(row)
            choice = resident._CatalogChoice(
                identity,
                ROOT,
                project,
                "archived" in listed["time"],
                resident._revision(listed),
            )
            return resident.review_target(
                source,
                ROOT,
                choice=choice,
                confirm_local=lambda target, **_: target,
                deadline=deadline,
            )

        def accept(review, *, cancelled, **_):
            self.assertFalse(cancelled())
            self.assertEqual(review.target.session_id, ROOT)
            self.assertEqual(review.target.directory, DIRECTORY)
            self.assertIs(review.target.archived, "archived" in row["time"])
            self.assertEqual(len(review.revision), 64)
            self.assertIn("conditional", review.warning)
            return review

        def act(target, operation, confirm=accept):
            return resident.review_archive(
                target, operation, confirm_local=confirm, deadline=deadline
            )

        with (
            # The same-connection native proof has its own real relay test.
            patch.object(resident.duplex, "_observe_native"),
            patch.object(resident.duplex, "_DuplexProcess", side_effect=Borrow),
            patch.object(
                resident.workspace_control, "admission", side_effect=admission
            ),
            patch.object(
                resident.workspace_control, "unchanged", side_effect=unchanged
            ),
        ):
            deadline = monotonic() + 10
            target = selection()
            self.assertIsNotNone(target)
            self.assertIs(act(target, DELETE), ops.Outcome.REFUSED)
            self.assertIs(act(target, ARCHIVE), ops.Outcome.COMPLETED)
            self.assertIs(act(target, UNARCHIVE), ops.Outcome.REFUSED)
            self.assertIs(act(selection(), UNARCHIVE), ops.Outcome.COMPLETED)

            def stop_before_patch(review, **_):
                nonlocal stop
                stop = True
                return review

            self.assertIs(
                act(selection(), ARCHIVE, stop_before_patch), ops.Outcome.REFUSED
            )
            stop = False

            def drift_before_patch(review, **_):
                row["title"] = "Changed during review"
                return review

            self.assertIs(
                act(selection(), ARCHIVE, drift_before_patch), ops.Outcome.REFUSED
            )
            wrong_readback = True
            self.assertIs(act(selection(), ARCHIVE), ops.Outcome.UNCERTAIN)
            self.assertIs(act(selection(), UNARCHIVE), ops.Outcome.REFUSED)
            self.assertEqual(writes, [True, False, True])
            self.assertTrue(source.mint_retired)
            for peer, method, _ in requests:
                if method == b"PATCH":
                    self.assertEqual(
                        [(op, path) for borrow, op, path in requests if borrow is peer][
                            -5:
                        ],
                        [
                            (b"GET", b"/api/location"),
                            (b"PATCH", route),
                            (b"GET", b"/api/location"),
                            (b"GET", route),
                            (b"GET", b"/api/location"),
                        ],
                    )


class SessionTreeDeleteOutcomeTests(unittest.TestCase):
    def delete(self, *, reply="success", during_review=None):
        store = NativeStore()
        store.delete_reply = reply
        catalog = tui_sessions.SessionCatalog(
            store.request,
            "workspace",
            WORKSPACE,
            ownership=lambda *_: "exclusive",
        )
        written = []
        document = SimpleNamespace(
            _owner=SimpleNamespace(
                data={"id": WORKSPACE},
                session_catalog=lambda: catalog,
                _reviewed_gateway=object(),
            )
        )
        broker = proposals.SessionProposals(document, None, b"k" * 32)
        review = broker._review = SimpleNamespace(
            target=SimpleNamespace(session_id="ses_notice_0"),
            deadline=monotonic() + 10,
            result=b"p",
        )

        def line(**_):
            if during_review is not None:
                during_review(store)
            return b"DELETE ses_notice_0\n"

        terminal = SimpleNamespace(
            discard_typeahead=lambda: None,
            write=lambda text, **_: written.append(text.strip()),
            line=line,
        )
        with patch.object(proposals.owners, "_is_attached", return_value=True):
            broker._delete_local(terminal, review, lambda: True)
        return review.result, written[-1], store.delete_count

    def test_failure_before_dispatch_says_nothing_was_deleted(self):
        for name, change in (
            ("active", lambda store: store.active.update(ses_notice_0=RUNNING)),
            ("lost-read", lambda store: setattr(store, "reads_fail", True)),
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    self.delete(during_review=change),
                    (b"n", "No session delete was admitted.", 0),
                )

    def test_failure_after_dispatch_is_unconfirmed_and_never_retried(self):
        for reply in ("lost", "malformed"):
            with self.subTest(reply=reply):
                self.assertEqual(
                    self.delete(reply=reply),
                    (
                        b"u",
                        "Deletion of session tree ses_notice_0 is unconfirmed. "
                        "Check the session list before trying again.",
                        1,
                    ),
                )

    def test_success_reports_the_deleted_tree(self):
        self.assertEqual(self.delete(), (b"s", "Deleted session tree ses_notice_0.", 1))


class SessionPanelProposalTests(unittest.TestCase):
    def test_exact_signed_catalog_selection_waits_for_foreground_and_reports_effect(
        self,
    ):
        manager = SimpleNamespace(
            role=ingress.ports.Role.MANAGER,
            origin="http://manager.localhost:40001",
            authority="manager.localhost:40001",
        )
        identity = SimpleNamespace(workspace_id=WORKSPACE)
        nonce, read_key = b"c" * 32, b"k" * 32
        deadline = monotonic() + 10
        retirements, replies = [], []
        key = proposals._mac(read_key, b"key")
        coord = SimpleNamespace(
            _manager=manager,
            _active=SimpleNamespace(registration=(manager, None, object())),
            _live=lambda: True,
            _workers=SimpleNamespace(
                on_retirement=lambda _, retired: retirements.append(retired) is None
            ),
        )
        source = object()
        document = SimpleNamespace(
            _owner=SimpleNamespace(_reviewed_gateway=source),
            _coordinator=coord,
            _snapshot=object(),
            _closed=Event(),
            _observe_grant=lambda *_args, **_kw: True,
        )
        grant = SimpleNamespace(
            scope=SimpleNamespace(manager_origin=manager.origin),
            expires_at=deadline,
        )
        broker = proposals.SessionProposals(document, grant, read_key)
        choices = (
            resident._CatalogChoice(identity, ROOT, ("project",), False, b"0" * 32),
            resident._CatalogChoice(identity, CHILD, ("project",), True, b"1" * 32),
        )
        exchange = ingress._RequestExchange(
            document._snapshot,
            object(),
            deadline,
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
            _write_session_action=lambda _, body, __: replies.append(body) is None,
        )
        coord._active.exchange = exchange

        def dispatch(stage, word, signer=key):
            route = (
                ingress.SESSION_ACTION_PROPOSE_PATH
                if stage == b"propose"
                else ingress.SESSION_ACTION_STATUS_PATH
            )
            encode = lambda word: base64.urlsafe_b64encode(word).rstrip(b"=")
            body = (
                b"catalog="
                + encode(nonce)
                + b"&word="
                + encode(word)
                + b"&proof="
                + encode(proposals._mac(signer, stage, nonce + word))
            )
            head = (
                b"POST "
                + route
                + b" HTTP/1.1\r\nHost: "
                + manager.authority.encode()
                + b"\r\nOrigin: "
                + manager.origin.encode()
                + b"\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "
                + str(len(body)).encode()
            )
            operation, phases, names, size, *_ = ingress._head(
                head, manager, manager_reads=True
            )
            self.assertEqual(phases, (ingress.Phase.MANAGER_READS,))
            self.assertEqual(size, len(body))
            broker.dispatch(
                ingress.Request(
                    operation,
                    manager.role,
                    manager.origin,
                    ingress._form(body, names),
                    exchange,
                )
            )

        terminal = SimpleNamespace(
            discard_typeahead=lambda: None,
            write=lambda *_args, **_kw: None,
            line=lambda **_: b"UNARCHIVE SESSION\n",
        )
        choice = b"u\x01" + bytes(30)
        dispatch(b"propose", choice)  # No approved catalog yet.
        broker.offer_catalog(nonce, choices, deadline=deadline)
        dispatch(b"propose", choice, read_key)  # Read proof authority is insufficient.
        dispatch(b"propose", b"u\x02" + bytes(30))  # Not an offered row.
        self.assertEqual(replies, [])
        target = resident.ResidentSessionTarget(
            identity, DIRECTORY, "project", CHILD, True, True
        )

        def review_target(bound, session, *, confirm_local, choice, selected, **_):
            self.assertIs(bound, source)
            self.assertEqual(session, CHILD)
            self.assertIs(choice, choices[1])
            self.assertTrue(selected())
            self.assertIs(confirm_local(target), target)
            return target

        def archive(bound, operation, *, confirm_local, deadline):
            self.assertIs(bound, target)
            self.assertIs(operation, UNARCHIVE)
            plan = resident.ResidentArchiveReview(target, operation, "b" * 64)
            self.assertIs(
                confirm_local(plan, deadline=deadline, cancelled=lambda: False), plan
            )
            return ops.Outcome.COMPLETED

        with (
            patch.object(proposals.owners, "_foreground", return_value=True),
            patch.object(resident, "review_target", side_effect=review_target),
            patch.object(resident, "review_archive", side_effect=archive) as effect,
        ):
            dispatch(b"propose", choice)
            self.assertEqual(replies, [None])  # Acknowledged, not applied.
            broker.service(terminal, held=lambda: True)
            effect.assert_not_called()
            self.assertTrue(retirements[0](True))
            status_nonce = b"p" * 32
            dispatch(b"status", status_nonce)
            self.assertEqual(replies[-1][:1], b"p")
            broker.service(terminal, held=lambda: True)
            effect.assert_called_once()
            status_nonce = b"s" * 32
            dispatch(b"status", status_nonce)
            expected = proposals._mac(key, b"result", b"s" + nonce + status_nonce)
            self.assertEqual(
                replies[-1], b"s" + base64.urlsafe_b64encode(expected).rstrip(b"=")
            )
            dispatch(b"status", status_nonce)
            dispatch(b"propose", choice)
            document._closed.set()
            dispatch(b"status", b"x" * 32)
            self.assertEqual(len(replies), 3)


if __name__ == "__main__":
    unittest.main()
