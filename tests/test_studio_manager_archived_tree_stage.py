"""Closed manager-only staged archive operations using a synthetic native API."""

from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import oc_box as box, workspace_control

from tools.studio_installed_fixture import (
    archive_session_scope as scope,
    archive_session_seed as seed,
    manager_archived_tree_stage as stage,
    manager_session_metadata as metadata,
    session_tree_target as target,
    workspace_setup,
)


_DIRECTORY = "/fixture/project"
_PROJECT = metadata.project_id(_DIRECTORY)
_ROOT = metadata.profile._ROOT
_BACKUP_ROOT = "ses_studio_backup_root"
_BACKUP_CHILD = "ses_studio_backup_child"
_BACKUP_TITLE = "Synthetic Studio encrypted tree"


class _SyntheticNative:
    def __init__(self, problem=None, *, allowed_ids=None):
        self.problem = problem
        self.allowed_ids = (
            {target.ROOT, target.CHILD} if allowed_ids is None else set(allowed_ids)
        )
        self.rows = {_ROOT: metadata.profile.planned_seed(_DIRECTORY, _PROJECT)}
        self.message_ids = {row["id"] for row in self.rows[_ROOT]["messages"]}
        self.writes = []

    def get(self, ident):
        return deepcopy(self.rows[ident])

    def request(self, method, route, data=None, **limits):
        if method == "POST":
            assert route == "/api/experimental/session/import"
            ident = data["info"]["id"]
            assert ident in self.allowed_ids and ident not in self.rows
            assert "archived" not in data["info"]["time"]
            for message in data["messages"]:
                assert message["id"] not in self.message_ids
                self.message_ids.add(message["id"])
            self.writes.append((method, route, ident))
            self.rows[ident] = deepcopy(data)
            return {"data": {"id": ident}}
        if method == "PATCH":
            ident = route.rsplit("/", 1)[-1]
            assert ident in (target.ROOT, target.CHILD) and data == {"archived": True}
            self.writes.append((method, route, data))
            if self.problem != "false-ack":
                self.rows[ident]["info"]["time"].update(archived=200, updated=201)
            if self.problem == "chat-changed":
                self.rows[_ROOT]["info"]["title"] = "Changed Chat"
            if self.problem == "foreign-edge":
                self.rows[ident]["info"]["parentID"] = _ROOT
            if self.problem == "message-changed":
                self.rows[ident]["messages"][0]["text"] = "Changed member"
            return None
        assert method == "GET"
        if route == "/api/session?limit=8&order=asc":
            return {
                "data": [deepcopy(row["info"]) for row in self.rows.values()],
                "cursor": {"next": None},
            }
        if route.endswith("/inbox") or route.endswith("/terminal"):
            return {"data": []}
        return {"data": deepcopy(self.rows[route.rsplit("/", 1)[-1]]["info"])}


class ArchivedTreeStagingTests(unittest.TestCase):
    def test_archived_tree_uses_distinct_ids_from_session_backup(self):
        self.assertEqual(target.ROOT, "ses_studio_archived_root")
        self.assertEqual(target.CHILD, "ses_studio_archived_child")
        self.assertTrue(
            {target.ROOT, target.CHILD}.isdisjoint({_BACKUP_ROOT, _BACKUP_CHILD, _ROOT})
        )

    def test_archived_opt_in_patches_only_the_fixed_members_and_preserves_chat(self):
        for archived in (False, True):
            expected_root, expected_child = (
                (target.ROOT, target.CHILD) if archived else (scope.ROOT, scope.CHILD)
            )
            server = _SyntheticNative(allowed_ids=(expected_root, expected_child))
            before = server.get(_ROOT)
            original = SimpleNamespace(
                root=_ROOT, staged=SimpleNamespace(_paths=(_DIRECTORY, "/fixture/home"))
            )
            until = monotonic() + 5
            action = (
                stage._ArchivedInspection(None, original, until) if archived else None
            )
            with (
                patch.object(seed.native, "history_source_quiet"),
                patch.object(
                    seed.native, "web_session_info", side_effect=lambda row: row
                ),
                patch.object(
                    seed.native,
                    "checked_export",
                    side_effect=lambda get, ident: server.get(ident),
                ),
                patch.object(
                    stage._ArchivedInspection,
                    "admit_write",
                    autospec=True,
                    side_effect=lambda *_, **__: nullcontext(),
                ) as guarded,
            ):
                rows = seed._seed_tree(
                    server.request,
                    original,
                    _PROJECT,
                    _DIRECTORY,
                    until,
                    archived_inspection=action,
                    verify_native=Mock(),
                )
            self.assertEqual(server.get(_ROOT), before)
            self.assertEqual(
                tuple(row["info"]["id"] for row in rows),
                (expected_root, expected_child),
            )
            self.assertEqual(rows[1]["info"]["parentID"], expected_root)
            self.assertEqual(
                [call for call in server.writes if call[0] == "PATCH"],
                [
                    ("PATCH", f"/api/session/{ident}", {"archived": True})
                    for ident in (target.ROOT, target.CHILD)
                ]
                if archived
                else [],
            )
            self.assertEqual(guarded.call_count, 4 if archived else 0)
            self.assertTrue(
                all(("archived" in row["info"]["time"]) is archived for row in rows)
            )

    def test_archived_tree_and_session_backup_coexist_without_session_or_message_collision(
        self,
    ):
        server = _SyntheticNative(
            allowed_ids={target.ROOT, target.CHILD, _BACKUP_ROOT, _BACKUP_CHILD}
        )
        original = SimpleNamespace(
            root=_ROOT,
            staged=SimpleNamespace(_paths=(_DIRECTORY, "/fixture/home")),
            has_archived_tree=False,
        )
        until = monotonic() + 5
        action = stage._ArchivedInspection(None, original, until)
        with (
            patch.object(seed.native, "history_source_quiet"),
            patch.object(seed.native, "web_session_info", side_effect=lambda row: row),
            patch.object(
                seed.native,
                "checked_export",
                side_effect=lambda get, ident: server.get(ident),
            ),
            patch.object(
                stage._ArchivedInspection,
                "admit_write",
                autospec=True,
                side_effect=lambda *_, **__: nullcontext(),
            ),
        ):
            archived_rows = seed._seed_tree(
                server.request,
                original,
                _PROJECT,
                _DIRECTORY,
                until,
                archived_inspection=action,
                verify_native=Mock(),
            )
            self.assertEqual(
                tuple(row["info"]["id"] for row in archived_rows),
                (target.ROOT, target.CHILD),
            )
            original.has_archived_tree = True
            archived_before = {
                ident: server.get(ident) for ident in (_ROOT, target.ROOT, target.CHILD)
            }
            # Colliding scope IDs must refuse cleanly.
            with (
                patch.object(scope, "ROOT", target.ROOT),
                patch.object(scope, "CHILD", target.CHILD),
                patch.object(scope, "MEMBERS", (target.ROOT, target.CHILD)),
                self.assertRaises(seed.SessionTreeUnverified),
            ):
                seed._seed_tree(
                    server.request,
                    original,
                    _PROJECT,
                    _DIRECTORY,
                    until,
                    verify_native=Mock(),
                )
            # Distinct backup IDs coexist cleanly alongside the archived tree.
            with (
                patch.object(scope, "ROOT", _BACKUP_ROOT),
                patch.object(scope, "CHILD", _BACKUP_CHILD),
                patch.object(scope, "MEMBERS", (_BACKUP_ROOT, _BACKUP_CHILD)),
                patch.object(scope, "TITLE", _BACKUP_TITLE),
            ):
                backup_rows = seed._seed_tree(
                    server.request,
                    original,
                    _PROJECT,
                    _DIRECTORY,
                    until,
                    verify_native=Mock(),
                )
        self.assertEqual(
            tuple(row["info"]["id"] for row in backup_rows),
            (_BACKUP_ROOT, _BACKUP_CHILD),
        )
        self.assertEqual(
            set(server.rows),
            {_ROOT, target.ROOT, target.CHILD, _BACKUP_ROOT, _BACKUP_CHILD},
        )
        for ident, prior in archived_before.items():
            self.assertEqual(server.get(ident), prior)

    def test_admit_write_holds_workspace_lock_and_stop_admission_and_catches_stop_race(
        self,
    ):
        for race in (
            None,
            "before-write",
            "during-write",
            "running-during-write",
            "held-admission",
        ):
            with self.subTest(race=race), TemporaryDirectory() as tmp:
                registry = Path(tmp) / "registry"
                ws = registry / "workspaces" / ("a" * 32)
                ws.mkdir(parents=True, mode=0o700)
                path = ws / "workspace.json"
                path.write_text('{"id":"' + "a" * 32 + '"}\n', encoding="ascii")
                path.chmod(0o600)
                stopped = {"ok": True}

                def require_stopped(*, deadline):
                    if not stopped["ok"]:
                        raise workspace_setup.WorkspaceSetupRefused("running")

                enrolled = SimpleNamespace(enrollment_is_current=lambda stage_obj: True)
                original = SimpleNamespace(
                    path=path,
                    root=_ROOT,
                    staged=SimpleNamespace(_unused_case=True),
                    _manager_seed=enrolled,
                    require_initial=Mock(),
                    require_stopped=Mock(side_effect=require_stopped),
                )
                until = monotonic() + 5
                action = stage._ArchivedInspection(object(), original, until)
                verify_native = Mock()
                with (
                    patch.object(workspace_setup, "admit_manager_seed"),
                    box.workspace_lock(path),
                ):
                    action.admit()
                    token = action.capture_stop()
                    self.assertTrue(workspace_control.unchanged(path, token))
                    if race == "before-write":
                        workspace_control.request_stop(path)
                        dispatched = False
                        with self.assertRaises(stage.ArchivedTreeStageUnverified):
                            with action.admit_write(verify_native):
                                dispatched = True
                        self.assertFalse(dispatched)
                        continue
                    if race == "held-admission":
                        with (
                            workspace_control.admission(path, timeout=0),
                            patch.object(workspace_control, "DEFAULT_TIMEOUT", 0.05),
                            self.assertRaises(workspace_control.ControlError),
                        ):
                            with action.admit_write(verify_native):
                                self.fail("entered write while admission held")
                        continue
                    if race is None:
                        with action.admit_write(verify_native):
                            # Exclusive admission lock must be held across the write.
                            with self.assertRaises(
                                workspace_control.ControlError
                            ) as exc:
                                with workspace_control.admission(path, timeout=0):
                                    self.fail("admission lock was not held")
                            self.assertEqual(exc.exception.category, "control-timeout")
                        self.assertEqual(verify_native.call_count, 2)
                        self.assertEqual(original.require_stopped.call_count, 4)
                    else:
                        with self.assertRaises(
                            (
                                stage.ArchivedTreeStageUnverified,
                                workspace_setup.WorkspaceSetupRefused,
                            )
                        ):
                            with action.admit_write(verify_native):
                                if race == "during-write":
                                    workspace_control.request_stop(path)
                                elif race == "running-during-write":
                                    stopped["ok"] = False

    def test_false_ack_changed_chat_edge_or_messages_prevent_stage_completion(self):
        for problem in ("false-ack", "chat-changed", "foreign-edge", "message-changed"):
            with self.subTest(problem=problem):
                server = _SyntheticNative(problem)
                original = SimpleNamespace(
                    root=_ROOT,
                    staged=SimpleNamespace(_paths=(_DIRECTORY, "/fixture/home")),
                )
                until = monotonic() + 5
                action = stage._ArchivedInspection(None, original, until)
                with (
                    patch.object(seed.native, "history_source_quiet"),
                    patch.object(
                        seed.native, "web_session_info", side_effect=lambda row: row
                    ),
                    patch.object(
                        seed.native,
                        "checked_export",
                        side_effect=lambda get, ident: server.get(ident),
                    ),
                    patch.object(
                        stage._ArchivedInspection,
                        "admit_write",
                        side_effect=lambda *_, **__: nullcontext(),
                    ),
                    self.assertRaises(stage.ArchivedTreeStageUnverified),
                ):
                    seed._seed_tree(
                        server.request,
                        original,
                        _PROJECT,
                        _DIRECTORY,
                        until,
                        archived_inspection=action,
                        verify_native=Mock(),
                    )
                self.assertTrue(action.spent)
                if problem != "message-changed":
                    self.assertEqual(
                        [row[1] for row in server.writes if row[0] == "PATCH"],
                        [f"/api/session/{target.ROOT}"],
                    )

    def test_disposable_stage_requires_literal_opt_in_and_its_provisioned_workspace(
        self,
    ):
        original = workspace_setup.PreparedSendWorkspace(
            object(),
            None,
            "a" * 32,
            "b" * 64,
            _ROOT,
            None,
            None,
            None,
        )
        with patch.object(seed, "prepare_archived_inspection") as launch:
            for approved in (False, 1, True):
                with self.assertRaises(stage.ArchivedTreeStageUnverified):
                    stage.prepare(
                        object(), original, approved=approved, deadline=monotonic() + 2
                    )
            launch.assert_not_called()

    def test_native_seed_boundary_refuses_without_the_original_lifecycle_scope(self):
        path = "/fixture/workspace.json"
        original = SimpleNamespace(path=path, require_initial=Mock())
        action = stage._ArchivedInspection(object(), original, monotonic() + 2)
        with (
            patch.object(workspace_setup, "admit_manager_seed"),
            self.assertRaises(stage.ArchivedTreeStageUnverified),
        ):
            action.admit()
        original.require_initial.assert_not_called()


if __name__ == "__main__":
    unittest.main()
