"""Reviewed foreground handoffs to the pinned child; no crypto, engine or real TTY."""

from contextlib import contextmanager, redirect_stdout
import io
import json
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import backups, tui_operation_io, tui_operations
from fixture_context import ContextTestCase


WORKSPACE = "a" * 32
OTHER = "b" * 32
DIRECTORY = "/synthetic-project"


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


class ReviewedHandoffTests(ContextTestCase):
    def setUp(self):
        self.enter_context(patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}))
        self.root = Path(self.enter_context(TemporaryDirectory()))
        project = self.root / "project"
        project.mkdir()
        (project / ".oc-box-id").write_text(WORKSPACE + "\n")
        stat = project.stat()
        self.runtime = FixtureRuntime(self.root / "state", project)
        record = self.runtime.state_root() / "workspaces" / WORKSPACE / "workspace.json"
        record.parent.mkdir(parents=True)
        record.write_text(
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
        self.archive = self.root / "workspace.ocbox"
        with tarfile.open(self.archive, "w") as archive:
            for name in (
                "home.age",
                "key.age",
                "manifest.age",
                "project.age",
                "registry.age",
            ):
                entry = tarfile.TarInfo(name)
                entry.size = 1
                archive.addfile(entry, io.BytesIO(b"x"))

    def inspection_request(self):
        controller = tui_operations.OperationController(self.runtime)
        plan = controller.prepare(
            "workspace-inspect", workspace=WORKSPACE, backup=str(self.archive)
        )
        return controller.confirm(plan, plan.confirmation)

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

    def test_missing_foreground_tty_never_launches_the_child(self):
        request = self.inspection_request()
        with (
            patch.object(tui_operations, "_host_guard"),
            patch.object(
                tui_operations,
                "_require_foreground",
                side_effect=tui_operations.OperationError("host-terminal-required"),
            ),
            patch.object(tui_operations, "_foreground_handoff") as handoff,
        ):
            outcome = tui_operations.handoff_reviewed_workspace_inspection(
                self.runtime, request
            )
        self.assertIs(outcome, tui_operations.InspectionOutcome.REFUSED)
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
        ):
            with self.subTest(case=case):
                request = self.inspection_request()
                seen = []

                @contextmanager
                def opened(path, identities, **bindings):
                    self.assertEqual((path, identities), (self.archive, []))
                    self.assertEqual(
                        bindings,
                        {
                            "reviewed_file": tui_operations.file_identity(self.archive),
                            "reviewed_parent": tui_operations.directory_identity(
                                self.archive.parent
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
                    self.assertNotIn(str(self.archive), " ".join(args))
                    request_fd, result_fd = pass_fds
                    envelope = json.loads(
                        os.pread(request_fd, tui_operations.MAX_REQUEST, 0)
                    )
                    self.assertEqual(
                        set(envelope), {tui_operations._FOREGROUND_INSPECT}
                    )
                    if case == "child-stale-file":
                        replacement = self.archive.with_suffix(".substitute")
                        replacement.write_bytes(self.archive.read_bytes())
                        replacement.replace(self.archive)
                    result = tui_operations.main(args[4:])
                    seen.append(os.pread(result_fd, tui_operations.MAX_RESULT, 0))
                    if case == "lost-ack":
                        os.ftruncate(result_fd, 0)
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
                            outcome = (
                                tui_operations.handoff_reviewed_workspace_inspection(
                                    self.runtime, request
                                )
                            )
                    else:
                        outcome = tui_operations.handoff_reviewed_workspace_inspection(
                            self.runtime, request
                        )
                expected = {
                    "match": tui_operations.InspectionOutcome.VERIFIED,
                    "foreign": tui_operations.InspectionOutcome.REFUSED,
                    "cancelled": tui_operations.InspectionOutcome.REFUSED,
                    "lost-ack": tui_operations.InspectionOutcome.UNCONFIRMED,
                    "no-summary": tui_operations.InspectionOutcome.REFUSED,
                    "child-stale-file": tui_operations.InspectionOutcome.REFUSED,
                }
                self.assertIs(outcome, expected[case], local.getvalue())
                self.assertEqual(len(seen), 1)
                self.assertEqual(set(json.loads(seen[0])), {"code", "inspected"})
                if case in {"match", "lost-ack"}:
                    self.assertEqual(
                        json.loads(local.getvalue())["source_workspace_id"], WORKSPACE
                    )
                else:
                    self.assertNotIn("source_workspace_id", local.getvalue())
                if case in {"no-summary", "child-stale-file"}:
                    crypto_open.assert_not_called()
                else:
                    crypto_open.assert_called_once()


if __name__ == "__main__":
    unittest.main()
