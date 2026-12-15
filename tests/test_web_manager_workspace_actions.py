from contextvars import Context
from copy import copy
import io
from pathlib import Path
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from oc_box import backups, session_backups, studio_session_provenance, tui_operations
from oc_box import web_manager_foreground as foreground
from oc_box import web_manager_operations as operations
from oc_box import web_manager_retained as lifetime
from oc_box import web_manager_workspace_actions as actions
from oc_box import web_studio_guest_durable_fence as guest_fence
from oc_box import web_studio_guest_host_history as history
from oc_box import web_studio_guest_native_host as native
from oc_box import web_studio_guest_passive_stop as passive
from oc_box import web_studio_guest_prepared_carrier as carrier
from oc_box import web_studio_guest_prepared_wire as prepared_wire
from oc_box.web_guest_worker_drain import DrainReview, _PendingTerminal


class ReviewedWorkspaceHandoff(unittest.TestCase):
    def test_workspace_scope_crosses_only_the_reviewed_foreground_effect(self):
        source = backups._StudioWorkspaceScope(
            "a" * 32, "b" * 64, "2026-01-01T00:00:00Z"
        )
        runtime = SimpleNamespace(container_project=lambda _: "/synthetic/project")
        for action in ("workspace-backup", "workspace-restore"):
            restore = action == "workspace-restore"
            request = {
                "action": action,
                "workspace": source.workspace,
                "project": "/synthetic/project",
                "backup": "/synthetic/archive.ocbox",
                "destination": "/synthetic/fresh" if restore else None,
                "portable": False,
                "identities": [],
                "recipients": [],
                "bindings": {"backup_file": [1, 2]} if restore else {},
            }
            original = None if restore else source.stopped
            with (
                self.subTest(action=action),
                patch.object(tui_operations, "_host_guard"),
                patch.object(tui_operations, "_require_foreground"),
                patch.object(
                    tui_operations,
                    "_foreground_handoff",
                    return_value=(
                        0,
                        tui_operations._effect_response(
                            0, tui_operations.InspectionOutcome.VERIFIED
                        ),
                    ),
                ) as handoff,
            ):
                self.assertIs(
                    tui_operations.handoff_reviewed_workspace_effect(
                        runtime, request, original=original, studio_scope=source
                    ),
                    tui_operations.InspectionOutcome.VERIFIED,
                )
                wire = handoff.call_args.args[1][tui_operations._FOREGROUND_EFFECT]
                self.assertEqual(
                    wire,
                    {
                        "request": request,
                        "original": original,
                        "workspace_history": [source.workspace, *source.stopped],
                    },
                )
                wire["original"] = None if restore else list(original)
                state = {"dispatched": False}

                def complete(*_args, interaction, **_kwargs):
                    interaction.dispatched()
                    interaction.restored = restore
                    return 0

                with (
                    patch.object(
                        tui_operations, "_selected_workspace", return_value=(None, {})
                    ),
                    patch.object(
                        tui_operations, "archive_kind", return_value="workspace"
                    ),
                    patch("oc_box.tui_operation_io.disable_core_dumps"),
                    patch.object(
                        tui_operations, "execute", side_effect=complete
                    ) as execute,
                ):
                    self.assertEqual(
                        tui_operations._reviewed_workspace_effect(runtime, wire, state),
                        0,
                    )
                    self.assertEqual(execute.call_args.kwargs["studio_scope"], source)
                    execute.reset_mock()
                    invalid = [True, ["f" * 32, *source.stopped]]
                    if not restore:
                        invalid.append([source.workspace, "f" * 64, source.started_at])
                    for scope in invalid:
                        with self.assertRaises(tui_operations.OperationError):
                            tui_operations._reviewed_workspace_effect(
                                runtime, {**wire, "workspace_history": scope}, state
                            )
                    execute.assert_not_called()

    def test_receipt_requires_exact_scope_and_verified_ciphertext(self):
        workspace = "a" * 32
        action = object.__new__(actions.WorkspaceActions)
        action._scope = operations.Scope(workspace, "browser", "generation")
        selected = [{"verified": "synthetic tree"}]
        action._checked_backup_exports = Mock(return_value=selected)
        root = Path("/synthetic/registry")
        row = SimpleNamespace(
            state_root=root,
            record_path=root / "workspaces" / workspace / "workspace.json",
        )
        data = {"id": workspace, "project": "/synthetic/project"}
        action._current = Mock(return_value=SimpleNamespace(row=row, data=data))
        checked, handoff = object(), object()
        action._launch = SimpleNamespace(_history=checked)
        custody = SimpleNamespace(_checked=checked)
        action._resident = SimpleNamespace(custody=custody)
        plan = actions._SessionBackupPlan(
            "ses_root",
            (
                (
                    "ses_root",
                    None,
                    "synthetic-project",
                    "/synthetic/project",
                    None,
                    None,
                ),
            ),
            Path("/synthetic/archive.ocsession"),
            (1, 2),
        )
        result = session_backups._VerifiedStudioCiphertext(123, "b" * 64)
        for kind, unconfirmed in (
            (None, False),
            (prepared_wire.TreePathKind.EMPTY, False),
            (prepared_wire.TreePathKind.EMPTY, True),
        ):
            with self.subTest(kind=kind, unconfirmed=unconfirmed):
                custody._tree_result = carrier._SessionTreeResult(
                    checked, handoff, True, path_kind=kind
                )
                calls = []

                def publish(*_args, **_kwargs):
                    calls.append("archive")
                    if unconfirmed:
                        raise session_backups.SessionBackupError(
                            "publication-unconfirmed"
                        )
                    return result

                def record(state_root, record_path, registration, source, ciphertext):
                    calls.append("receipt")
                    self.assertEqual((state_root, record_path), (root, row.record_path))
                    self.assertIs(registration, data)
                    self.assertEqual(source.subpath, "")
                    self.assertIs(ciphertext, result)

                with (
                    patch.object(
                        session_backups, "_publish_studio_tree", side_effect=publish
                    ),
                    patch.object(
                        studio_session_provenance, "record", side_effect=record
                    ),
                ):
                    if unconfirmed:
                        with self.assertRaisesRegex(
                            session_backups.SessionBackupError,
                            "publication-unconfirmed",
                        ):
                            action._publish_session_backup(handoff, plan)
                    else:
                        self.assertIs(
                            action._publish_session_backup(handoff, plan),
                            operations.Outcome.COMPLETED,
                        )
                self.assertEqual(
                    calls,
                    ["archive", "receipt"] if kind and not unconfirmed else ["archive"],
                )

    def test_resident_handoff_uses_exact_receipt_release_and_fresh_plan_once(self):
        backup = operations.Operation.WORKSPACE_BACKUP
        restore = operations.Operation.WORKSPACE_RESTORE
        session_backup = operations.Operation.SESSION_BACKUP
        completed = operations.State.COMPLETED
        uncertain = operations.State.UNCERTAIN
        refused = operations.State.REFUSED
        for operation, receipt_kind, fault, state in (
            (backup, "workspace", None, completed),
            (restore, "workspace", None, completed),
            (session_backup, "workspace", None, completed),
            (backup, "workspace", "terminal-verified", completed),
            (backup, "workspace", "terminal-not-stopped", uncertain),
            (session_backup, "workspace", "terminal-other-attachment", uncertain),
            (restore, "workspace", "terminal-other-mode", uncertain),
            (backup, "workspace", "unconfirmed-without-terminal", uncertain),
            (backup, "host", "unconfirmed-without-terminal", uncertain),
            (backup, "workspace", "release", uncertain),
            (restore, "workspace", "copied-receipt", uncertain),
            (session_backup, "workspace", "truthy-receipt", uncertain),
            (backup, "workspace", "missing-receipt", uncertain),
            (restore, "workspace", "different-source", uncertain),
            (restore, "workspace", "competing-host-claim", uncertain),
            (backup, "workspace", "reap", uncertain),
            (restore, "workspace", "missing-stop", uncertain),
            (backup, "workspace", "different-stop-receipt", uncertain),
            (backup, "workspace", "different-stop-ticket", uncertain),
            (session_backup, "workspace", "stop-child", uncertain),
            (restore, "workspace", "incomplete-release", uncertain),
            (restore, "workspace", "new-fence", refused),
            (backup, "workspace", "new-plan", refused),
            (session_backup, "workspace", "new-output-parent", refused),
            (restore, "workspace", "writer-result", uncertain),
            (backup, "workspace", "expired-result", completed),
            (restore, "workspace", "wrong-operation", completed),
            (backup, "workspace", "wrong-launch", completed),
            (backup, "host", None, completed),
            (restore, "host", None, completed),
            (restore, "host", "copied-receipt", uncertain),
            (backup, "host", "missing-host-claim", uncertain),
        ):
            with self.subTest(operation=operation, receipt=receipt_kind, fault=fault):
                action = object.__new__(actions.WorkspaceActions)
                workspace = "a" * 32
                action._scope = scope = operations.Scope(workspace, "b", "c")
                action._runtime = SimpleNamespace(
                    runtime_safeguard=SimpleNamespace(current=lambda: None)
                )
                action._resident_finalization = None
                target, ticket = object(), object()
                identity = SimpleNamespace(
                    workspace_id=workspace,
                    container_id="b" * 64,
                    started_at="2026-01-01T00:00:00Z",
                )
                pending = (
                    _PendingTerminal(object(), object())
                    if fault is not None and fault.startswith("terminal-")
                    else None
                )
                checked = carrier.CheckedHistory(
                    identity, b"synthetic history", pending
                )
                run = SimpleNamespace(
                    _release_attempted=fault != "incomplete-release",
                    _blocked=True,
                    _target=target,
                    _ticket=ticket,
                )
                lock_file = SimpleNamespace(closed=True)
                owner = SimpleNamespace(_retained_studio=None)
                producer = SimpleNamespace(
                    _owner=owner,
                    _proof=SimpleNamespace(_lock_file=lock_file),
                    _plan=SimpleNamespace(target=target),
                )
                custody = SimpleNamespace(
                    _on_owner_thread=lambda: True,
                    _result=native.Result.RECEIPT_RECORDED,
                    exit_code=0,
                    _child=SimpleNamespace(returncode=1 if fault == "reap" else 0),
                    _input=SimpleNamespace(closed=True),
                    _output=SimpleNamespace(closed=True),
                    _checked=checked,
                    _workspace_receipt=None,
                )
                resident = action._resident = SimpleNamespace(
                    _producer=producer,
                    custody=custody,
                    run=run,
                    stop_token="token",
                    _same_custody=lambda: True,
                    identity=identity,
                )
                launch = action._launch = SimpleNamespace(
                    owner=resident,
                    retirement=(
                        DrainReview.UNCONFIRMED
                        if pending is not None
                        or fault == "unconfirmed-without-terminal"
                        else DrainReview.VERIFIED
                    ),
                    _workspace_only=fault != "terminal-other-mode",
                    terminal_prepared=object() if pending is not None else None,
                    _identity=identity,
                    _history=checked,
                    outcome=foreground.Outcome.CLOSED,
                )
                release = lifetime.Release(DrainReview.VERIFIED, "released")
                retained = action._retained = SimpleNamespace(
                    _release=release,
                    _resident_launch=launch,
                    _resident_owner=resident,
                    _resident_producer=producer,
                    owner=owner,
                    _held=(None, lock_file),
                    _context=Context(),
                )
                if receipt_kind == "host":
                    published = object.__new__(history._Pass)
                    issued = published.receipt = history.HostHistoryReceipt(
                        checked, published, None, 0, "a" * 64
                    )
                    if fault != "missing-host-claim":
                        setattr(custody, history._CLAIM, published)
                else:
                    issued = custody._workspace_receipt = (
                        carrier.WorkspaceHistoryReceipt(checked, "a" * 64)
                    )
                supplied = issued
                if fault == "copied-receipt":
                    supplied = copy(issued)
                    self.assertIsNot(supplied, issued)
                elif fault == "truthy-receipt":
                    supplied = custody._workspace_receipt = SimpleNamespace(
                        source=checked
                    )
                elif fault == "missing-receipt":
                    supplied = None
                elif fault == "different-source":
                    custody._checked = carrier.CheckedHistory(
                        identity, checked._payload
                    )
                elif fault == "competing-host-claim":
                    setattr(custody, history._CLAIM, object.__new__(history._Pass))
                if fault != "missing-stop":
                    stop_receipt = (
                        copy(issued) if fault == "different-stop-receipt" else supplied
                    )
                    stop_ticket = (
                        object() if fault == "different-stop-ticket" else ticket
                    )
                    stop = passive._Pass(launch, stop_ticket, stop_receipt)
                    stop.attempted = True
                    if fault != "terminal-not-stopped":
                        stop.terminal_stopped = pending
                    if fault == "terminal-other-attachment":
                        stop.terminal = object()
                    if fault == "stop-child":
                        stop.child = object()
                    setattr(custody, passive._CLAIM, stop)
                action._controller = Mock()
                action._current = Mock(
                    return_value=SimpleNamespace(
                        row=SimpleNamespace(record_path=object())
                    )
                )
                session_plan = None
                if operation is session_backup:
                    session_plan = actions._SessionBackupPlan(
                        "ses_root", (), Path("/synthetic/archive.ocsession"), (1, 2)
                    )
                    action._session_output = Mock(
                        return_value=(
                            session_plan.output,
                            (1, 3)
                            if fault == "new-output-parent"
                            else session_plan.parent_identity,
                        )
                    )
                    request = session_plan
                else:
                    request = {"reviewed": "opaque test binding"}
                action._publish_session_backup = Mock(
                    return_value=operations.Outcome.COMPLETED
                )
                action._plan = Mock(
                    return_value=SimpleNamespace(
                        request={} if fault == "new-plan" else request
                    )
                )
                coordinator = action._coordinator = operations.OperationCoordinator(
                    scope,
                    operations=frozenset({operation}),
                    prepare=lambda *_: object(),
                    execute=action._execute,
                )
                receipt = coordinator.request(scope, operation)
                review = coordinator.review(scope, receipt)
                result = action._result = coordinator.begin_local_handoff(
                    review,
                    revalidate=lambda plan: operations.RevalidatedPlan(
                        plan, (object(), request, time.monotonic() + 10)
                    ),
                )
                audience = actions._ArchiveResultAudience(
                    operations.Scope("a", "b", "c")
                    if fault == "wrong-launch"
                    else scope,
                    b"x" * 24 + bytes(8),
                    backup if fault == "wrong-operation" else operation,
                )
                deadline = time.monotonic() + (0 if fault == "expired-result" else 10)
                handoff = launch._workspace_handoff = actions._ResidentArchiveHandoff(
                    action, result, audience, deadline, session_plan
                )
                with (
                    patch.object(
                        actions.sys, "stderr", new_callable=io.StringIO
                    ) as terminal,
                    patch.object(tui_operations, "_host_guard"),
                    patch.object(tui_operations, "_require_foreground"),
                    patch.object(lifetime, "_active", None),
                    patch.object(
                        guest_fence,
                        "lookup",
                        return_value=guest_fence.Observation(
                            guest_fence.Status.UNRESOLVED
                            if fault == "new-fence"
                            else guest_fence.Status.ABSENT
                        ),
                    ),
                    patch.object(
                        actions.workspace_control, "unchanged", return_value=True
                    ),
                    patch.object(history, "verify_publication") as mirror_readback,
                    patch.object(history, "_saved") as mirror_file,
                    patch.object(
                        tui_operations,
                        "handoff_reviewed_workspace_effect",
                        return_value=(
                            tui_operations.InspectionOutcome.UNCONFIRMED
                            if fault == "writer-result"
                            else tui_operations.InspectionOutcome.VERIFIED
                        ),
                    ) as writer,
                ):
                    self.assertIsNone(coordinator.status(scope, receipt))
                    final = actions.finish_resident_archive(
                        retained,
                        archive_receipt=supplied,
                        release=(
                            lifetime.Release(DrainReview.VERIFIED, "released")
                            if fault == "release"
                            else release
                        ),
                    )
                    self.assertIs(final.status.state, state)
                    self.assertEqual(result.status(), final.status)
                    self.assertIsNone(
                        actions.finish_resident_archive(
                            retained, archive_receipt=issued, release=release
                        )
                    )
                    mirror_readback.assert_not_called()
                    mirror_file.assert_not_called()
                    finalized = state is not uncertain or fault == "writer-result"
                    if finalized and fault not in (
                        "expired-result",
                        "wrong-operation",
                        "wrong-launch",
                    ):
                        self.assertIsNotNone(final.delivery)
                        same_bytes = actions._ArchiveResultAudience(
                            scope, audience.proposal, operation
                        )
                        self.assertIsNone(final.delivery.take(same_bytes))
                        self.assertEqual(
                            final.delivery.take(audience), (operation, state)
                        )
                        self.assertIsNone(final.delivery.take(audience))
                    else:
                        self.assertIsNone(final.delivery)
                    if state is completed or fault == "writer-result":
                        if operation is session_backup:
                            writer.assert_not_called()
                            action._publish_session_backup.assert_called_once_with(
                                handoff, session_plan
                            )
                        else:
                            action._publish_session_backup.assert_not_called()
                            writer.assert_called_once_with(
                                action._runtime,
                                request,
                                original=(identity.container_id, identity.started_at)
                                if operation is backup
                                else None,
                                **(
                                    {
                                        "studio_scope": backups._StudioWorkspaceScope(
                                            workspace,
                                            identity.container_id,
                                            identity.started_at,
                                        )
                                    }
                                    if receipt_kind == "workspace"
                                    else {}
                                ),
                            )
                        self.assertIn(
                            "could not be verified"
                            if fault == "writer-result"
                            else "and verified",
                            terminal.getvalue(),
                        )
                    else:
                        writer.assert_not_called()
                        action._publish_session_backup.assert_not_called()
                        self.assertIn(
                            "No archive writer ran"
                            if state is uncertain
                            else "before writer dispatch",
                            terminal.getvalue(),
                        )

    def test_resident_inspection_can_finish_before_any_history_handoff(self):
        operation = operations.Operation.WORKSPACE_INSPECT
        action = object.__new__(actions.WorkspaceActions)
        action._scope = scope = operations.Scope("a", "b", "c")
        action._runtime = object()
        action._resident = object()
        action._check_document = Mock()
        action._current = Mock()
        request = object()
        coordinator = operations.OperationCoordinator(
            scope,
            operations=frozenset({operation}),
            prepare=lambda *_: object(),
            execute=action._execute,
        )
        receipt = coordinator.request(scope, operation)
        review = coordinator.review(scope, receipt)
        with (
            patch.object(
                tui_operations,
                "handoff_reviewed_workspace_inspection",
                return_value=tui_operations.InspectionOutcome.VERIFIED,
            ) as inspect,
            patch.object(tui_operations, "handoff_reviewed_workspace_effect") as writer,
            patch.object(history, "verify_publication") as mirror_readback,
        ):
            result = coordinator.confirm_and_dispatch(
                review,
                revalidate=lambda plan: operations.RevalidatedPlan(
                    plan, (None, request, time.monotonic() + 10)
                ),
            )
        self.assertIs(result.state, operations.State.COMPLETED)
        inspect.assert_called_once_with(action._runtime, request)
        writer.assert_not_called()
        mirror_readback.assert_not_called()
        self.assertEqual(action._check_document.call_count, 2)
        self.assertEqual(action._current.call_count, 2)

    def test_detached_result_expires_at_the_one_shot_read_boundary(self):
        audience = actions._ArchiveResultAudience(
            operations.Scope("a", "b", "c"),
            b"x" * 24 + bytes(8),
            operations.Operation.WORKSPACE_BACKUP,
        )
        reply = actions._ArchiveResult(audience, 100, operations.State.COMPLETED)
        with self.assertRaises(TypeError):
            copy(reply)
        with patch.object(actions, "monotonic", return_value=100):
            self.assertIsNone(reply.take(audience))
        with patch.object(actions, "monotonic", return_value=99):
            self.assertIsNone(reply.take(audience))

    def test_removal_receipt_is_not_finalized_scope_or_purge_authority(self):
        workspace = "a" * 32
        operation = operations.Operation.WORKSPACE_PURGE
        for observation, notice in (
            (guest_fence.Observation(guest_fence.Status.ABSENT), "has not finalized"),
            (
                guest_fence.Observation(
                    guest_fence.Status.UNRESOLVED, guest_fence.Phase.RECEIPT
                ),
                "A stored retirement receipt cannot authorize removal",
            ),
        ):
            with self.subTest(observation=observation):
                action = object.__new__(actions.WorkspaceActions)
                action._scope = scope = operations.Scope(workspace, "b", "c")
                action._choice = action._result = action._opened = None
                action._grant = grant = SimpleNamespace(
                    expires_at=time.monotonic() + 10
                )
                action._reads = SimpleNamespace(_grant_is_current=lambda _: True)
                action._check_document = Mock()
                action._launch = SimpleNamespace(
                    _identity=SimpleNamespace(
                        workspace_id=workspace, container_id="d" * 64
                    )
                )
                action._current = Mock(
                    return_value=SimpleNamespace(
                        row=SimpleNamespace(
                            workspace_id=workspace,
                            project="/example/project",
                            record_path="/example/registry/workspace.json",
                        ),
                        data={
                            "container": "oc-box-" + workspace,
                            "home_volume": "oc-box-home-" + workspace,
                        },
                    )
                )
                execute = Mock(wraps=action._execute)
                action._coordinator = operations.OperationCoordinator(
                    scope,
                    operations=frozenset({operation}),
                    prepare=action._prepare,
                    execute=execute,
                )
                terminal = Mock()
                with (
                    patch.object(tui_operations, "_require_foreground"),
                    patch.object(guest_fence, "lookup", return_value=observation),
                    patch.object(
                        actions.tui_storage, "prepare_workspace_purge"
                    ) as purge,
                    patch.object(actions, "_local_line") as prompt,
                ):
                    receipt = action.request(grant, operation)
                    result = action.review_local(terminal, receipt)
                self.assertEqual(
                    result, operations.Status(operations.State.REFUSED, None)
                )
                self.assertEqual(action.status(grant, receipt), result)
                self.assertIn(notice, terminal.write.call_args.args[0])
                self.assertIn("Original container", terminal.write.call_args.args[0])
                self.assertIsNone(action._result)
                execute.assert_not_called()
                purge.assert_not_called()
                prompt.assert_not_called()

    def test_receipt_requires_verified_drain_and_original_retirement(self):
        for owner_release in (DrainReview.UNCONFIRMED, DrainReview.VERIFIED):
            with self.subTest(owner_release=owner_release):
                # This models only the typed observation boundary; no listener,
                # controlling terminal, process, archive or engine is opened.
                action = object.__new__(actions.WorkspaceActions)
                action._scope = scope = operations.Scope("a", "b", "c")
                action._runtime = object()
                action._current = Mock()
                action._controller = Mock()
                original = ("a" * 64, "2026-01-01T00:00:00Z")
                proof = SimpleNamespace(
                    _retired=True,
                    _lock_file=SimpleNamespace(closed=True),
                    owner=SimpleNamespace(_retained_studio=None),
                )
                action._launch = proof._foreground_studio = SimpleNamespace(
                    owner=proof,
                    retirement=DrainReview.WAITING,
                    _identity=SimpleNamespace(
                        container_id=original[0], started_at=original[1]
                    ),
                )
                action._retained = SimpleNamespace(_release=None)
                request = {"reviewed": "opaque test binding"}
                action._plan = Mock(return_value=SimpleNamespace(request=request))
                action._coordinator = coordinator = operations.OperationCoordinator(
                    scope,
                    operations=frozenset({operations.Operation.WORKSPACE_BACKUP}),
                    prepare=lambda *_: object(),
                    execute=action._execute,
                )
                receipt = coordinator.request(
                    scope, operations.Operation.WORKSPACE_BACKUP
                )
                review = coordinator.review(scope, receipt)
                result = action._result = coordinator.begin_local_handoff(
                    review,
                    revalidate=lambda plan: operations.RevalidatedPlan(
                        plan, (object(), request, time.monotonic() + 10)
                    ),
                )
                coordinator.revoke()  # Listener teardown cannot erase local status.
                self.assertIsNone(coordinator.status(scope, receipt))
                with (
                    patch.object(tui_operations, "_require_foreground"),
                    patch.object(
                        tui_operations,
                        "handoff_reviewed_workspace_effect",
                        return_value=tui_operations.InspectionOutcome.VERIFIED,
                    ) as handoff,
                ):
                    self.assertIs(
                        action.finish_local(result).state, operations.State.RUNNING
                    )
                    action._launch.retirement = DrainReview.VERIFIED
                    self.assertIs(
                        action.finish_local(result).state, operations.State.RUNNING
                    )
                    handoff.assert_not_called()
                    action._retained._release = SimpleNamespace(verdict=owner_release)
                    final = action.finish_local(result)
                    if owner_release is DrainReview.VERIFIED:
                        self.assertIs(final.state, operations.State.COMPLETED)
                        handoff.assert_called_once_with(
                            action._runtime, request, original=original
                        )
                    else:
                        self.assertIs(final.state, operations.State.UNCERTAIN)
                        handoff.assert_not_called()
                    self.assertIsNone(action.finish_local(result))
                    self.assertEqual(result.status(), final)
