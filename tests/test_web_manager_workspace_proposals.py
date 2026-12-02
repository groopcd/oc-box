import base64
from contextlib import contextmanager
import hmac
from pathlib import Path
import time
import unittest
from threading import Event, Lock
from types import SimpleNamespace
from unittest.mock import Mock, patch

from oc_box import tui_operation_io
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_operations as operations
from oc_box import web_manager_session_proposals as session_proposals
from oc_box import web_manager_workspace_actions as actions
from oc_box import web_manager_workspace_proposals as proposals


class ReviewedWorkspaceProposals(unittest.TestCase):
    def test_signed_status_reports_approved_handoff_without_claiming_completion(self):
        self.exercise_proposal("committed")

    def test_writer_refuses_before_review_or_commit_if_receiver_is_not_current(self):
        for scenario in (
            "absent",
            "unproved",
            "expired",
            "replaced",
            "lost during review",
            "seal refused",
            "coordinator expired after seal",
        ):
            with self.subTest(scenario=scenario):
                self.exercise_proposal(scenario)

    def test_read_only_inspection_does_not_require_a_receiver(self):
        self.exercise_proposal("inspection")

    def test_session_backup_binds_the_original_catalog_row_until_handoff(self):
        for scenario in ("committed", "catalog replaced during review"):
            with self.subTest(scenario=scenario):
                self.exercise_proposal(scenario, session_backup=True)

    def exercise_proposal(self, scenario, *, session_backup=False):
        inspection = scenario == "inspection"
        manager, use, snapshot = object(), object(), object()
        original = SimpleNamespace(
            _producer=SimpleNamespace(_reviewed_gateway=object())
        )
        origin = "http://manager.example.invalid:9876"
        coordinator = SimpleNamespace(
            _live=lambda: True,
            _manager=manager,
            _workers=SimpleNamespace(on_retirement=Mock(return_value=True)),
            _active=SimpleNamespace(registration=(manager, None, use)),
        )
        document = SimpleNamespace(
            _coordinator=coordinator,
            _closed=Event(),
            _snapshot=snapshot,
            _owner=original,
            _observe_grant=Mock(return_value=True),
            _lock=Lock(),
        )
        grant = SimpleNamespace(
            scope=SimpleNamespace(manager_origin=origin),
            expires_at=time.monotonic() + 20,
        )
        document._grant = grant
        document._grant_is_current = lambda candidate: candidate is grant
        action = object.__new__(actions.WorkspaceActions)
        action._scope = operations.Scope("workspace", "paired", "generation")
        action._resident, action._reads, action._grant = original, document, grant
        action._choice = action._result = action._opened = None
        action._check_document = Mock()
        action._current = Mock()
        request = {
            "project": "/example/project",
            "backup": "/example/backup.ocbox",
            "destination": "/example/fresh",
        }
        action._plan = Mock(
            return_value=SimpleNamespace(request=request, confirmation=object())
        )
        action._controller = Mock()
        action._controller.confirm.return_value = request
        read_key = b"f" * 32
        selection, catalog = object(), b"c" * 32
        sessions = None
        operation = (
            operations.Operation.WORKSPACE_INSPECT
            if inspection
            else operations.Operation.WORKSPACE_RESTORE
        )
        if session_backup:
            operation = operations.Operation.SESSION_BACKUP
            sessions = session_proposals.SessionProposals(document, grant, read_key)
            sessions.offer_catalog(
                catalog, (object(), selection), deadline=grant.expires_at
            )
            member = (
                "sesBackup",
                None,
                "synthetic-project",
                "/example/project",
                None,
                None,
            )
            plan = actions._SessionBackupPlan(
                "sesBackup",
                (member,),
                Path("/example/sessions.ocsession"),
                (1, 2),
            )
            action._prepare_session_backup = Mock(
                return_value=actions._Review(operation, None, plan)
            )
            action._session_output = Mock(
                return_value=(plan.output, plan.parent_identity)
            )
        effect = Mock(return_value=operations.Outcome.COMPLETED)
        action._coordinator = operations.OperationCoordinator(
            action._scope,
            operations=frozenset({operation}),
            prepare=action._prepare,
            execute=effect,
        )
        receiver = object.__new__(proposals.Receiver)
        receiver.arm = Mock()
        receiver.waiting = Mock(return_value=True)
        receiver.proof_current = Mock(return_value=scenario != "unproved")
        receiver.abandon = Mock()
        receiver.stop_unsealed = Mock()
        receiver_arg = None if scenario in ("absent", "inspection") else receiver
        action._launch = SimpleNamespace(
            _archive_receiver=receiver_arg, _workspace_handoff=None
        )

        @contextmanager
        def seal(audience, *, until, deadline):
            entry = action._coordinator._active
            self.assertTrue(action._coordinator._lock.locked())
            self.assertTrue(document._lock.locked())
            self.assertTrue(broker._lock.locked())
            self.assertIs(entry.state, operations.State.REVIEWING)
            self.assertIsNone(action._launch._workspace_handoff)
            if scenario == "coordinator expired after seal":
                entry.deadline = time.monotonic() - 1
            yield scenario != "seal refused"
            if scenario == "committed":
                self.assertIs(entry.state, operations.State.RUNNING)

        receiver.seal = Mock(side_effect=seal)
        broker = proposals.WorkspaceProposals(
            document, grant, read_key, action, receiver=receiver_arg, sessions=sessions
        )
        document._workspace_proposals = None if session_backup else broker
        document._session_backup_proposals = broker if session_backup else None
        key = proposals._mac(
            read_key, b"session-backup-key" if session_backup else b"key"
        )
        replies = []
        exchange = ingress._RequestExchange(
            snapshot,
            object(),
            grant.expires_at,
            *([lambda *_: True] * 12),
            _write_workspace_action=lambda _, reply, __: replies.append(reply) is None,
        )
        coordinator._active.exchange = exchange
        token = b"t" * 24 + b"\0" * 8
        word = (b"i" if inspection else b"r") + bytes(31)
        if session_backup:
            word = b"s\x01" + bytes(30)

        def dispatch(stage, word, mac_key=key, *, choice=catalog, route=None):
            selecting = session_backup and stage == b"propose"
            names = (
                (b"ticket", b"catalog", b"word", b"proof")
                if selecting
                else (b"ticket", b"word", b"proof")
            )
            data = (token, choice, word) if selecting else (token, word)
            proof = proposals._mac(mac_key, stage, b"".join(data))
            form = b"&".join(
                name + b"=" + base64.urlsafe_b64encode(value).rstrip(b"=")
                for name, value in zip(names, (*data, proof), strict=True)
            )
            if route is None:
                route = b"session-backup" if session_backup else b"workspace-operation"
            path = b"/oc-box/studio/" + route + b"/" + stage
            site = SimpleNamespace(
                origin=origin,
                authority=origin.removeprefix("http://"),
                role=ingress.ports.Role.MANAGER,
            )
            head = (
                b"POST "
                + path
                + b" HTTP/1.1\r\nHost: "
                + site.authority.encode()
                + b"\r\nOrigin: "
                + origin.encode()
                + b"\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "
                + str(len(form)).encode()
            )
            if selecting:
                with self.assertRaises(ingress.IngressError):
                    ingress._head(head, site, manager_reads=True, read_only_chat=True)
            op, _, wanted, _, _, _, _, _ = ingress._head(head, site, manager_reads=True)
            self.assertEqual(wanted, names)
            request = ingress.Request(
                op, site.role, origin, ingress._form(form, wanted), exchange
            )
            broker.dispatch(request)

        def signed_state(code, nonce):
            self.assertEqual(replies[-1][:1], code)
            self.assertTrue(
                hmac.compare_digest(
                    base64.urlsafe_b64decode(replies[-1][1:] + b"="),
                    proposals._mac(key, b"result", code + token + nonce),
                )
            )

        terminal = Mock()
        if session_backup:
            answers = iter(("APPROVE SESSION BACKUP",))
        elif inspection:
            answers = iter((request["backup"], "INSPECT ARCHIVE"))
        else:
            answers = iter(
                (request["backup"], request["destination"], "APPROVE ARCHIVE HANDOFF")
            )

        def line(*_, **__):
            answer = next(answers)
            if scenario == "lost during review" and answer == "APPROVE ARCHIVE HANDOFF":
                receiver.proof_current.return_value = False
            if scenario == "catalog replaced during review":
                sessions.offer_catalog(
                    b"d" * 32, (object(), object()), deadline=grant.expires_at
                )
            return answer

        with (
            patch.object(proposals.owners, "_foreground", return_value=True),
            patch.object(actions.tui_operations, "_require_foreground"),
            patch.object(actions, "_local_line", side_effect=line) as prompt,
            patch.object(action, "request", wraps=action.request) as request_action,
            patch.object(tui_operation_io, "protect_private_input"),
        ):
            dispatch(b"propose", word, b"w" * 32)
            # Even a valid original-document proof cannot request a session merge.
            with self.assertRaises(ingress.IngressError):
                dispatch(b"propose", word, route=b"session-restore")
            if session_backup:
                # With a valid MAC, a different catalog still cannot select a row.
                dispatch(b"propose", word, choice=b"x" * 32)
                dispatch(b"propose", b"r\x01" + bytes(30))
            else:
                # Even a valid original-document proof cannot offer removal.
                dispatch(b"propose", b"d" + bytes(31))
            self.assertEqual(replies, [])
            coordinator._workers.on_retirement.assert_not_called()
            receiver.arm.assert_not_called()
            dispatch(b"propose", word)
            self.assertEqual(replies, [None])  # HTTP acknowledgement is not status.
            if receiver_arg is not None:
                audience, result_key = receiver.arm.call_args.args
                self.assertEqual(
                    result_key,
                    proposals._mac(
                        key,
                        b"archive-receiver-key",
                        token + (catalog if session_backup else b"") + word,
                    ),
                )
            self.assertIsNone(broker.service(terminal, held=lambda: True))
            request_action.assert_not_called()
            dispatch(b"status", b"p" * 32)
            signed_state(b"p", b"p" * 32)
            _, retired = coordinator._workers.on_retirement.call_args.args
            self.assertIs(retired(True), True)
            if receiver_arg is not None:
                self.assertIsNone(broker.service(terminal, held=lambda: True))
                request_action.assert_not_called()
            receiver.waiting.return_value = False
            if scenario == "expired":
                broker._proposal.deadline = time.monotonic() - 1
            if scenario == "replaced":
                action._launch._archive_receiver = object()
            handoff = broker.service(terminal, held=lambda: True)
            if session_backup:
                self.assertIs(
                    action._prepare_session_backup.call_args.args[0], selection
                )
            if scenario == "committed":
                self.assertIs(type(handoff), actions._ResidentArchiveHandoff)
                self.assertIs(handoff, action._launch._workspace_handoff)
                self.assertIs(audience, handoff.audience)
                self.assertIs(audience.scope, action._scope)
                self.assertEqual(audience.proposal, token)
                self.assertIs(audience.operation, operation)
                self.assertIs(handoff.session_backup, plan if session_backup else None)
                receiver.seal.assert_called_once_with(
                    audience,
                    until=broker._proposal.deadline,
                    deadline=handoff.result_deadline,
                )
                request_action.assert_called_once_with(grant, operation)
                receiver.proof_current.return_value = False  # Loss after commit.
                receiver.abandon.assert_not_called()
                code = b"a"
            elif inspection:
                request_action.assert_called_once_with(grant, operation)
                effect.assert_called_once()
                receiver.seal.assert_not_called()
                self.assertIsNone(handoff)
                code = b"s"
            else:
                if scenario in ("absent", "unproved", "expired", "replaced"):
                    request_action.assert_not_called()
                    prompt.assert_not_called()
                else:
                    request_action.assert_called_once_with(grant, operation)
                    receiver.abandon.assert_called_once_with(audience)
                    if scenario in (
                        "lost during review",
                        "catalog replaced during review",
                    ):
                        receiver.seal.assert_not_called()
                    else:
                        receiver.seal.assert_called_once()
                self.assertIsNone(handoff)
                self.assertIsNone(action._result)
                self.assertIsNone(action._launch._workspace_handoff)
                code = b"n"
            dispatch(b"status", b"a" * 32)
            signed_state(code, b"a" * 32)
            replies.clear()
            dispatch(b"propose", word)
            dispatch(b"status", b"a" * 32)
            broker.service(terminal, held=lambda: True)
            self.assertEqual(replies, [])
            if not inspection:
                effect.assert_not_called()
