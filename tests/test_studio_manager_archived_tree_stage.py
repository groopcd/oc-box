"""Closed manager-only staged archive operations using a synthetic native API."""

from copy import deepcopy
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import (
    archive_session_seed as seed,
    manager_archived_tree_stage as stage,
    manager_session_metadata as metadata,
    session_tree_target as target,
    workspace_setup,
)


_DIRECTORY = "/fixture/project"
_PROJECT = metadata.project_id(_DIRECTORY)
_ROOT = metadata.profile._ROOT


class _SyntheticNative:
    def __init__(self, problem=None):
        self.problem = problem
        self.rows = {_ROOT: metadata.profile.planned_seed(_DIRECTORY, _PROJECT)}
        self.writes = []

    def get(self, ident):
        return deepcopy(self.rows[ident])

    def request(self, method, route, data=None, **limits):
        if method == "POST":
            assert route == "/api/experimental/session/import"
            ident = data["info"]["id"]
            assert ident in (target.ROOT, target.CHILD)
            assert "archived" not in data["info"]["time"]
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
    def test_archived_opt_in_patches_only_the_fixed_members_and_preserves_chat(self):
        for archived in (False, True):
            server = _SyntheticNative()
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
                    stage._ArchivedInspection, "before_write", autospec=True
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
                tuple(row["info"]["id"] for row in rows), (target.ROOT, target.CHILD)
            )
            self.assertEqual(rows[1]["info"]["parentID"], target.ROOT)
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
                    patch.object(stage._ArchivedInspection, "before_write"),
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
