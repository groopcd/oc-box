"""Synthetic exact-workspace backup reviews; no crypto, engine or real TTY."""

from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import backups, tui_operation_io, tui_operations, tui_sessions, tui_storage
from oc_box import web_manager_access as access
from oc_box import web_manager_backup_review as backup
from oc_box import web_manager_operations as ops
from oc_box.web_manager_session_actions import SessionSelection
from oc_box.web_studio_guest import GuestGrant
from fixture_context import ContextTestCase
from test_tui_sessions import NativeFixture, session


WORKSPACE = "a" * 32
OTHER = "b" * 32
DIRECTORY = "/synthetic-project"
SESSION = "ses_reviewed"
WI = ops.Operation.WORKSPACE_INSPECT
WB = ops.Operation.WORKSPACE_BACKUP
WR = ops.Operation.WORKSPACE_RESTORE
SB = ops.Operation.SESSION_BACKUP
SI = ops.Operation.SESSION_INSPECT
SR = ops.Operation.SESSION_RESTORE


class FixtureRuntime:
    PACKAGE = Path(tui_operations.__file__).parent
    DISTROS = {"synthetic": {}}

    class BoxError(Exception):
        pass

    def __init__(self, state, project):
        self.state, self.project = state, project

    def state_root(self):
        return self.state

    def validate_project(self, project):
        assert project == self.project

    def maintenance_host_env(self):
        return {}

    def container_project(self, registration):
        return registration["container_project"]

    def __getattr__(self, name):
        raise AssertionError(f"Unexpected launcher access: {name}")


class BackupReviewTests(ContextTestCase):
    def setUp(self):
        self.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        self.root = Path(self.enter_context(TemporaryDirectory()))
        project = self.root / "project"
        project.mkdir()
        (project / ".oc-box-id").write_text(WORKSPACE + "\n")
        stat = project.stat()
        self.runtime = FixtureRuntime(self.root / "state", project)
        self.record_path = (
            self.runtime.state_root() / "workspaces" / WORKSPACE / "workspace.json"
        )
        self.record_path.parent.mkdir(parents=True)
        self.record_path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "id": WORKSPACE,
                    "project": str(project),
                    "project_identity": [stat.st_dev, stat.st_ino],
                    "container_project": DIRECTORY,
                    "container": "oc-box-" + WORKSPACE,
                    "home_volume": "oc-box-home-" + WORKSPACE,
                    "home": "/synthetic-home",
                    "image": "synthetic-image",
                    "distro": "synthetic",
                }
            )
        )
        self.record = tui_storage.read_workspace_action(self.runtime, WORKSPACE)
        self.owner = access.ManagerScope(
            WORKSPACE,
            "c" * 32,
            "d" * 64,
            "http://127.0.0.1:8123",
            "http://127.0.0.2:8124",
        )
        self.current_owner = self.owner
        self.manager = access.ManagerAccess(
            self.owner,
            observe_owner=lambda: self.current_owner,
            observe_browser=lambda browser: browser,
        )
        self.grant = self.approve(access.Capability.BACKUP, access.Capability.RESTORE)
        self.scope = ops.Scope(WORKSPACE, "local-manager", self.owner.owner_generation)
        self.workspace_archive = self.envelope("workspace.ocbox", "workspace")
        self.session_archive = self.envelope("session.ocsession", "session")
        self.choice = backup.ArchiveChoice(str(self.workspace_archive))
        self.native = NativeFixture(session(SESSION, DIRECTORY))
        self.catalog = tui_sessions.SessionCatalog(
            self.native, "workspace", WORKSPACE, ownership=lambda *_: "process-local"
        )
        self.catalog.list(DIRECTORY)
        self.selection = SessionSelection(
            self.grant, self.catalog, DIRECTORY, SESSION, 1
        )
        self.current_selection = self.selection
        self.install_worker()

    def envelope(self, name, kind):
        components = {"key.age", "manifest.age"} | (
            {"sessions.age"}
            if kind == "session"
            else {"project.age", "registry.age", "home.age"}
        )
        if kind == "workspace-host":
            components.add("host.age")
        path = self.root / name
        with tarfile.open(path, "w") as archive:
            for name in sorted(components):
                entry = tarfile.TarInfo(name)
                entry.size = 1
                archive.addfile(entry, io.BytesIO(b"x"))
        return path

    def approve(self, *capabilities):
        return self.manager.approve(
            GuestGrant(monotonic() + 60), frozenset(capabilities)
        )

    def install_worker(self, **kwargs):
        worker_args = {
            "access": self.manager,
            "grant": self.grant,
            "record": self.record,
            "selection": self.selection,
            "observe_selection": lambda: self.current_selection,
        } | kwargs
        self.worker = backup.BackupReviewWorker(self.runtime, self.scope, **worker_args)
        self.coordinator = ops.OperationCoordinator(
            self.scope,
            operations=backup.OPERATIONS,
            execute=self.worker.execute,
            prepare=lambda scope, operation: self.worker.prepare(
                scope, operation, choice=self.choice
            ),
        )

    def review(self, operation=WI, *, available=True):
        receipt = self.coordinator.request(self.scope, operation)
        review = self.coordinator.review(self.scope, receipt)
        self.assertEqual(review is not None, available)
        return receipt, review

    def dispatch(self, review, *, approved=True, check=None):
        return self.coordinator.confirm_and_dispatch(
            review,
            revalidate=check
            or (lambda plan: self.worker.revalidate(plan, approved=approved)),
        )

    def test_typed_gap_matrix_never_dispatches_any_backup_or_restore(self):
        matrix = (
            (
                WB,
                backup.ArchiveChoice(str(self.root / "full.ocbox")),
                backup.ArchiveKind.FULL,
                backup.ExecutionGap.WORKSPACE_DRAIN_REQUIRED,
            ),
            (
                WB,
                backup.ArchiveChoice(str(self.root / "portable.ocbox"), portable=True),
                backup.ArchiveKind.PORTABLE,
                backup.ExecutionGap.WORKSPACE_DRAIN_REQUIRED,
            ),
            (
                WR,
                backup.ArchiveChoice(
                    str(self.workspace_archive), str(self.root / "fresh")
                ),
                backup.ArchiveKind.WORKSPACE,
                backup.ExecutionGap.WORKSPACE_RESTORE_UNAVAILABLE,
            ),
            (
                SB,
                backup.ArchiveChoice(str(self.root / "new.ocsession")),
                backup.ArchiveKind.SESSION,
                backup.ExecutionGap.SESSION_SOURCE_REQUIRED,
            ),
            (
                SR,
                backup.ArchiveChoice(str(self.session_archive)),
                backup.ArchiveKind.SESSION,
                backup.ExecutionGap.SESSION_SOURCE_REQUIRED,
            ),
            (
                SI,
                backup.ArchiveChoice(str(self.session_archive)),
                backup.ArchiveKind.SESSION,
                backup.ExecutionGap.SESSION_INSPECTION_UNAVAILABLE,
            ),
        )
        with patch.object(
            tui_operations, "handoff_reviewed_workspace_inspection"
        ) as inspection:
            for operation, self.choice, kind, gap in matrix:
                with self.subTest(operation=operation, kind=kind):
                    receipt, review = self.review(operation)
                    plan = review.plan
                    self.assertIs(type(plan), backup.BackupPlan)
                    self.assertEqual(plan.workspace, WORKSPACE)
                    self.assertEqual(plan.archive_kind, kind)
                    self.assertEqual(plan.execution_gap, gap)
                    self.assertEqual(
                        plan.session_id, SESSION if operation in (SB, SI, SR) else None
                    )
                    if operation is SR:
                        self.assertEqual(plan.destination, DIRECTORY)
                    self.assertEqual(
                        self.dispatch(review),
                        ops.Status(ops.State.REFUSED, ops.Stage.PREPARING),
                    )
                    self.assertIsNone(self.dispatch(review))
                    self.assertEqual(
                        self.coordinator.status(self.scope, receipt).state,
                        ops.State.REFUSED,
                    )
        inspection.assert_not_called()
        self.assertEqual(self.native.mutations(), [])
        self.assertFalse((self.root / "fresh").exists())

    def test_only_finite_operation_and_locally_pinned_paths(self):
        with self.assertRaises(TypeError):
            self.coordinator.request(
                self.scope, WI, archive=str(self.workspace_archive)
            )
        self.assertIsNone(self.coordinator.request(self.scope, "workspace-inspect"))
        self.assertIsNone(
            self.coordinator.request(self.scope, ops.Operation.WORKSPACE_PURGE)
        )
        for field in (
            "host",
            "include_opencode",
            "auth_export",
            "identities",
            "recipients",
            "password",
        ):
            with self.subTest(field=field), self.assertRaises(TypeError):
                backup.ArchiveChoice(str(self.workspace_archive), **{field: True})
        for choice in (
            {"archive": str(self.workspace_archive)},
            backup.ArchiveChoice(str(self.envelope("host.ocbox", "workspace-host"))),
            backup.ArchiveChoice(str(self.session_archive)),
            backup.ArchiveChoice(
                str(self.workspace_archive), destination=str(self.root / "new")
            ),
        ):
            with self.subTest(choice=choice):
                self.choice = choice
                self.review(available=False)
        link = self.root / "redirect"
        link.symlink_to(self.workspace_archive)
        self.choice = backup.ArchiveChoice(str(link))
        self.review(available=False)

    def test_unapproved_or_cancelled_reviews_do_not_hand_off(self):
        with patch.object(
            tui_operations, "handoff_reviewed_workspace_inspection"
        ) as handoff:
            _, review = self.review()
            self.assertEqual(self.dispatch(review, approved=1).state, ops.State.REFUSED)
            receipt, review = self.review()
            self.assertEqual(
                self.coordinator.cancel(self.scope, receipt).state, ops.State.CANCELLED
            )
            self.assertIsNone(self.dispatch(review))
            _, review = self.review()

            def replace_plan(plan):
                self.assertIsNotNone(self.worker.revalidate(plan, approved=True))
                return ops.RevalidatedPlan(
                    plan, replace(plan, archive=str(self.session_archive))
                )

            self.assertEqual(
                self.dispatch(review, check=replace_plan).state, ops.State.REFUSED
            )
        handoff.assert_not_called()

    def test_stale_path_after_confirmation_and_same_id_registry_swap_refuse(self):
        with patch.object(
            tui_operations, "handoff_reviewed_workspace_inspection"
        ) as handoff:
            _, review = self.review()

            def replace_archive(plan):
                checked = self.worker.revalidate(plan, approved=True)
                self.assertIsNotNone(checked)
                replacement = self.workspace_archive.with_suffix(".substitute")
                replacement.write_bytes(self.workspace_archive.read_bytes())
                replacement.replace(self.workspace_archive)
                return checked

            self.assertEqual(
                self.dispatch(review, check=replace_archive).state, ops.State.REFUSED
            )
            _, review = self.review()
            replacement = self.record_path.with_suffix(".substitute")
            replacement.write_bytes(self.record_path.read_bytes())
            replacement.replace(self.record_path)
            self.assertEqual(self.dispatch(review).state, ops.State.REFUSED)
        handoff.assert_not_called()

    def test_original_live_session_and_current_grant_required(self):
        self.choice = backup.ArchiveChoice(str(self.root / "new.ocsession"))
        for drift in ("same-id-selection", "metadata", "catalog-source"):
            with self.subTest(drift=drift):
                _, review = self.review(SB)
                if drift == "same-id-selection":
                    self.current_selection = replace(self.selection, generation=2)
                elif drift == "metadata":
                    self.native.values[SESSION]["title"] = "stale"
                else:
                    old_request = self.catalog.request
                    self.catalog.request = NativeFixture(session(SESSION, DIRECTORY))
                self.assertEqual(self.dispatch(review).state, ops.State.REFUSED)
                self.current_selection = self.selection
                self.native.values[SESSION] = session(SESSION, DIRECTORY)
                if drift == "catalog-source":
                    self.catalog.request = old_request
        self.install_worker(
            grant=self.approve(access.Capability.STATUS), selection=None
        )
        self.choice = backup.ArchiveChoice(str(self.workspace_archive))
        self.review(available=False)
        self.install_worker(read_only=True)
        self.review()
        self.install_worker(read_only=True)
        self.choice = backup.ArchiveChoice(str(self.root / "new.ocbox"))
        self.review(WB, available=False)

    def manifest(self):
        return {
            "kind": "portable",
            "source_workspace_id": WORKSPACE,
            "project": str(self.runtime.project),
            "container_project": DIRECTORY,
            "created_at": "2026-01-01",
            "architecture": "synthetic",
            "configuration": {
                "distro": "synthetic",
                "home": "/synthetic-home",
                "devices": [],
                "podman_args": [],
                "ready": True,
                "cpus": "2",
                "memory": "2g",
                "pids": 64,
                "credentials": {"mode": "env", "env": [], "vault": []},
            },
            "sessions": {"sessions": []},
            "expanded_byte_limit": 1024,
        }

    def test_missing_foreground_tty_never_launches_the_child(self):
        _, review = self.review()
        with (
            patch.object(tui_operations, "_host_guard"),
            patch.object(
                tui_operations,
                "_require_foreground",
                side_effect=tui_operations.OperationError("host-terminal-required"),
            ),
            patch.object(tui_operations, "_foreground_handoff") as handoff,
        ):
            status = self.dispatch(review)
        self.assertEqual(status.state, ops.State.REFUSED)
        handoff.assert_not_called()

    def test_real_private_descriptor_exchange_with_synthetic_archive_unlock(self):
        # Emulate only the subprocess boundary and decrypt. The memfd/result,
        # child request reconstruction, manifest and path validators are real.
        for case in (
            "match",
            "foreign",
            "cancelled",
            "lost-ack",
            "no-summary",
            "child-stale-file",
            "grant-retired",
        ):
            with self.subTest(case=case):
                self.install_worker()
                _, review = self.review()
                waiting = self.coordinator.request(self.scope, WI)
                seen = []

                @contextmanager
                def opened(path, identities, **bindings):
                    self.assertEqual((path, identities), (self.workspace_archive, []))
                    self.assertEqual(
                        bindings,
                        {
                            "reviewed_file": tui_operations.file_identity(
                                self.workspace_archive
                            ),
                            "reviewed_parent": tui_operations.directory_identity(
                                self.workspace_archive.parent
                            ),
                        },
                    )
                    if case == "cancelled":
                        raise KeyboardInterrupt
                    manifest = self.manifest()
                    if case == "foreign":
                        manifest["source_workspace_id"] = OTHER
                    yield manifest, None, None

                def child(args, *, env, pass_fds, cwd):
                    self.assertEqual(
                        args[3], str(self.runtime.PACKAGE / "tui_operations.py")
                    )
                    self.assertEqual(args[4::2], ["--request-fd", "--result-fd"])
                    self.assertEqual(tuple(map(int, args[5::2])), pass_fds)
                    self.assertNotIn(str(self.workspace_archive), " ".join(args))
                    request_fd, result_fd = pass_fds
                    envelope = json.loads(
                        os.pread(request_fd, tui_operations.MAX_REQUEST, 0)
                    )
                    self.assertEqual(
                        set(envelope), {tui_operations._FOREGROUND_INSPECT}
                    )
                    if case == "child-stale-file":
                        replacement = self.workspace_archive.with_suffix(".substitute")
                        replacement.write_bytes(self.workspace_archive.read_bytes())
                        replacement.replace(self.workspace_archive)
                    result = tui_operations.main(args[4:])
                    seen.append(os.pread(result_fd, tui_operations.MAX_RESULT, 0))
                    if case == "lost-ack":
                        os.ftruncate(result_fd, 0)
                    if case == "grant-retired":
                        self.manager.revoke(self.grant)
                    return result

                with (
                    patch.object(tui_operations, "box", self.runtime),
                    patch.object(tui_operations, "_host_guard"),
                    patch.object(tui_operations, "_require_foreground"),
                    patch.object(tui_operation_io, "disable_core_dumps"),
                    patch.object(tui_operations.subprocess, "call", side_effect=child),
                    patch.object(backups.crypto, "tools"),
                    patch.object(backups.resource, "setrlimit"),
                    patch.object(backups.os, "geteuid", return_value=12345),
                    patch.object(
                        backups.crypto, "opened", side_effect=opened
                    ) as crypto_open,
                    redirect_stdout(io.StringIO()) as local,
                ):
                    if case == "no-summary":
                        with patch.object(backups, "inspect_backup"):
                            status = self.dispatch(review)
                    else:
                        status = self.dispatch(review)
                expected = {
                    "match": ops.State.COMPLETED,
                    "foreign": ops.State.REFUSED,
                    "cancelled": ops.State.REFUSED,
                    "lost-ack": ops.State.UNCERTAIN,
                    "no-summary": ops.State.REFUSED,
                    "child-stale-file": ops.State.REFUSED,
                    "grant-retired": ops.State.UNCERTAIN,
                }
                self.assertEqual(status.state, expected[case], local.getvalue())
                self.assertEqual(len(seen), 1)
                self.assertEqual(set(json.loads(seen[0])), {"code", "inspected"})
                if case in {"match", "lost-ack", "grant-retired"}:
                    self.assertEqual(
                        json.loads(local.getvalue())["source_workspace_id"], WORKSPACE
                    )
                else:
                    self.assertNotIn("source_workspace_id", local.getvalue())
                if case in {"no-summary", "child-stale-file"}:
                    crypto_open.assert_not_called()
                else:
                    crypto_open.assert_called_once()
                if case in {"lost-ack", "grant-retired"}:
                    self.assertIsNone(self.coordinator.request(self.scope, WI))
                    self.assertEqual(
                        self.coordinator.status(self.scope, waiting).state,
                        ops.State.REFUSED,
                    )


if __name__ == "__main__":
    unittest.main()
