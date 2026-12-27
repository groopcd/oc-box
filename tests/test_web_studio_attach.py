"""Unit tests for direct live Studio attachment, full mode, and honest stopped-only boundaries."""

import base64
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
from threading import Lock
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree

from oc_box import (
    factory_client,
    file_preview,
    file_preview_host,
    history_recovery,
    host_file_open_policy,
    native_tabs,
    oc_box as box,
    status_report,
    tui_limit_apply,
    tui_limits,
    ui_state,
    web_manager_access as access,
    web_manager_native_pair as pairing,
    web_manager_operations as operations,
    web_manager_owner as owners,
    web_manager_page as page,
    web_manager_reservations as ports,
    web_named_protocol,
    web_studio_attach as attach,
    web_studio_file_preview,
    web_studio_guest_owner as guest,
    workspace_preferences,
    workspace_service as service,
)
from oc_box.web_manager_operations import Operation, State
from oc_box.web_manager_stock_session import selected_session


def _implementation_fixture(workspace_id):
    models = {
        "implementer": "fixture/writer",
        "reviewer": "fixture/checker",
        "independent_reviewer": "fixture/regression",
    }
    goal = "PRIVATE_SYNTHETIC_GOAL\nPreserve the original request."
    inputs = {
        "workspace_id": workspace_id,
        "base": "a" * 40,
        "path": "pkg/example.py",
        "goal": goal,
        "image": "sha256:" + "b" * 64,
        **models,
    }
    run = {
        "id": "F-0000000000000008",
        "workflow": "python-implementation",
        "workflow_version": 1,
        "source": "studio",
        "state": "awaiting_approval",
        "base": inputs["base"],
        "path": inputs["path"],
        "test_image": inputs["image"],
        "test_result": "passed",
        "digest": "d" * 64,
        "patch_available": True,
        "goal": goal,
        "patch": "PRIVATE_SYNTHETIC_PATCH",
        "steps": [
            {
                "id": role,
                "model": model,
                "state": "complete",
                "session_id": "ses_" + role,
            }
            for role, model in {
                "plan": models["implementer"],
                "implement": models["implementer"],
                "reviewer": models["reviewer"],
                "independent_reviewer": models["independent_reviewer"],
            }.items()
        ],
        "stages": [
            {"id": "plan", "depends_on": [], "state": "complete"},
            {"id": "implement", "depends_on": ["plan"], "state": "complete"},
            {
                "id": "reviewer",
                "depends_on": ["implement"],
                "state": "complete",
                "outcome": "accepted",
            },
            {
                "id": "independent_reviewer",
                "depends_on": ["implement"],
                "state": "complete",
                "outcome": "accepted",
            },
            {
                "id": "test",
                "depends_on": ["implement"],
                "state": "complete",
                "outcome": "passed",
            },
            {
                "id": "approve",
                "depends_on": ["reviewer", "independent_reviewer", "test"],
                "state": "awaiting_approval",
            },
        ],
    }
    view = {
        "workspace_id": workspace_id,
        "generation": "b" * 32,
        "ready": True,
        "paused": False,
        "capabilities": [
            "start_workflow",
            "finding_target",
            "inspect_edit",
            "approve_edit",
        ],
        "workflows": [
            {"id": "python-implementation", "version": 1, "model_roles": list(models)}
        ],
        "runs": [run],
    }
    return inputs, view, run


def _fake_terminal(answers=()):
    queue = list(answers)
    written = []

    class FakeTTY:
        interactive = True

        def check(self):
            return None

        def discard_typeahead(self):
            return None

        def write(self, text, *, deadline=None):
            written.append(text)

        def line(self, *, deadline, cancelled=lambda: False):
            if queue:
                return queue.pop(0)
            return None

    return FakeTTY(), written


def _native_root(ident, directory, **overrides):
    return {
        "id": ident,
        "projectID": "global",
        "location": {"directory": directory},
        "time": {"created": 1, "updated": 2},
        **overrides,
    }


class AttachedStudioOwnerTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(
            patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(root / "state")})
        )
        self.project = root / "project"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data.update(ready=True, opencode_version="2.6.4")
        box.atomic_json(self.path, self.data)
        self.connection = {
            "url": "http://127.0.0.1:41234",
            "password": "P" * 32,
            "workspace": self.data["id"],
            "version": self.data["opencode_version"],
            "session": "ses_active_root",
        }
        self.cid = "c" * 64
        self.started_at = "2026-12-13T00:00:00Z"

    def _make_owner(self, *, owning=False, control_socket=None):
        with (
            patch.object(
                web_named_protocol,
                "_running_instance",
                return_value=(self.cid, self.started_at),
            ),
            patch.object(
                service,
                "api",
                return_value={"pid": 4242, "version": self.connection["version"]},
            ),
        ):
            return attach.AttachedStudioOwner(
                box,
                self.path,
                self.data,
                self.connection,
                owning=owning,
                control_socket=control_socket,
            )

    def test_a_slow_podman_is_not_reported_as_a_failed_container_check(self):
        slow = box.BoxError("podman exceeded its 15s timeout; operation stopped.")
        slow.__cause__ = subprocess.TimeoutExpired("podman", 15)
        for failure, expected in (
            (slow, "Podman did not answer in time"),
            (web_named_protocol.OwnerLeaseError(), "failed validation"),
        ):
            with (
                self.subTest(expected=expected),
                patch.object(
                    web_named_protocol, "_running_instance", side_effect=failure
                ),
                self.assertRaisesRegex(attach.AttachedStudioError, expected),
            ):
                attach.AttachedStudioOwner(box, self.path, self.data, self.connection)

    def test_host_open_follows_the_terminal_policy_for_an_unsaved_choice(self):
        with patch.object(
            host_file_open_policy, "enabled", autospec=True, return_value=True
        ) as policy:
            owner = self._make_owner()
            self.assertTrue(web_studio_file_preview._host_open_enabled(owner))
            policy.assert_called_with(
                box.PACKAGE, home=Path.home(), registry=box.state_root()
            )
            fields = owner.live_settings_read()["preference_fields"]
            self.assertIs(
                next(f for f in fields if f["key"] == "host_file_open")["inherited"],
                True,
            )
            # The terminal keeps the automatic default off for restored work.
            owner.data["restored_from"] = "b" * 32
            self.assertFalse(web_studio_file_preview._host_open_enabled(owner))

    def test_host_open_on_waits_for_a_studio_restart_and_off_applies_at_once(self):
        def save(enabled):
            workspace_preferences.set_preferences(
                self.path, self.data["id"], host_file_open=enabled
            )

        save(False)
        owner = self._make_owner()
        save(True)
        self.assertFalse(web_studio_file_preview._host_open_enabled(owner))
        owner = self._make_owner()
        self.assertTrue(web_studio_file_preview._host_open_enabled(owner))
        save(False)
        self.assertFalse(web_studio_file_preview._host_open_enabled(owner))

    def test_host_open_with_podman_args_warns_and_can_be_switched_off(self):
        self.data["podman_args"] = ["--volume=/synthetic:/data"]
        box.atomic_json(self.path, self.data)
        (self.project / "notes.txt").write_text("synthetic\n")
        workspace_preferences.set_preferences(
            self.path, self.data["id"], host_file_open=True
        )
        preview = web_studio_file_preview.live_file_preview
        with patch.object(
            file_preview_host, "readiness_reason", return_value=None
        ) as desktop:
            owner = self._make_owner()
            reply = preview(owner, {"path": "notes.txt"})
            self.assertTrue(reply["hostOpenAllowed"], reply)
            self.assertIn("--podman-arg", reply["hostOpenNote"])

            with (
                patch.object(file_preview, "client_binding") as binding,
                patch.object(
                    file_preview, "host_export_mounts", return_value=("/synthetic",)
                ) as exports,
            ):
                binding.return_value = (self.cid, {})
                self.assertEqual(owner.host_mount_sources(), ("/synthetic",))
                self.assertTrue(binding.call_args.kwargs["custom_args"])
                self.assertTrue(exports.call_args.kwargs["custom_args"])

            desktop.return_value = "desktop-session-unavailable"
            reply = preview(owner, {"path": "notes.txt"})
            self.assertFalse(reply["hostOpenAllowed"])
            self.assertIn("desktop session", reply["hostOpenNote"])
            desktop.return_value = None

            workspace_preferences.set_preferences(
                self.path, self.data["id"], host_file_open_podman_args=False
            )
            reply = preview(owner, {"path": "notes.txt"})
            self.assertFalse(reply["hostOpenAllowed"])
            self.assertIn("is off for this workspace", reply["hostOpenNote"])
            refused = preview(owner, {"path": "notes.txt", "action": "open_host"})
            self.assertEqual(refused["message"], reply["hostOpenNote"])

            owner.data["restore_incomplete"] = True
            self.assertIn(
                "unfinished restore",
                preview(owner, {"path": "notes.txt"})["hostOpenNote"],
            )
            del owner.data["restore_incomplete"]

            # With host opening off altogether there is nothing to explain.
            workspace_preferences.set_preferences(
                self.path, self.data["id"], host_file_open=False
            )
            reply = preview(owner, {"path": "notes.txt"})
            self.assertFalse(reply["hostOpenAllowed"])
            self.assertNotIn("hostOpenNote", reply)

    def test_strict_mount_check_on_applies_at_once_and_off_waits_for_restart(self):
        def save(strict):
            workspace_preferences.set_preferences(
                self.path, self.data["id"], host_file_open_strict=strict
            )

        def inventory(owner):
            with (
                patch.object(
                    file_preview, "client_binding", return_value=(self.cid, {})
                ),
                patch.object(
                    file_preview, "host_export_mounts", return_value=("/synthetic",)
                ) as exports,
            ):
                owner.host_mount_sources()
            return exports.call_args.kwargs["strict"]

        owner = self._make_owner()
        self.assertFalse(inventory(owner))
        save(True)
        self.assertTrue(inventory(owner))
        owner = self._make_owner()
        save(False)
        self.assertTrue(inventory(owner))
        self.assertFalse(inventory(self._make_owner()))
        # An unreadable choice must not weaken the check.
        self.path.with_name(workspace_preferences.FILE_NAME).write_text("{}")
        self.assertTrue(web_studio_file_preview.strict_choice(owner))

    def test_owner_pins_identity_and_tracks_control_socket_liveness(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(left.close)
        self.addCleanup(right.close)

        owner = self._make_owner(owning=False, control_socket=left)
        self.assertTrue(owners._is_attached(owner))
        self.assertEqual(owner.identity.workspace_id, self.data["id"])
        self.assertEqual(owner.identity.container_id, self.cid)
        self.assertEqual(owner.identity.native_pid, 4242)
        self.assertEqual(owner.identity.version, self.connection["version"])
        self.assertIs(owner.current(deadline=monotonic() + 5), owner.identity)
        self.assertTrue(owner.claim_gateway(owner.identity))
        self.assertFalse(owner.claim_gateway(owner.identity))

        # Closing the peer side of the owner control socket drops liveness immediately.
        right.close()
        self.assertFalse(owner._in_original_scope())
        self.assertIsNone(owner.current(deadline=monotonic() + 5))

    def test_factory_reads_and_writes_are_bound_to_the_verified_workspace(self):
        owner = self._make_owner()
        wid = owner.identity.workspace_id
        generation = "b" * 32
        models = {"coder": "fixture/coder", "reviewer": "fixture/reviewer"}
        check = Mock()
        snapshot = {
            "workspace_id": wid,
            "generation": generation,
            "ready": True,
            "paused": False,
            "capabilities": [
                "start_review",
                "cancel_run",
                "reconcile_run",
                "approve_edit",
                "test_edit",
            ],
            "workflows": [{"id": "diff-review", "models": models}],
            "runs": [
                {"id": "F-running", "state": "running", "cancel_requested": True},
                {
                    "id": "F-check",
                    "state": "uncertain",
                    "reason": "outcome",
                    "steps": [
                        {"state": "submitting", "activity": "Waiting on native review"}
                    ],
                },
                {
                    "id": "F-proposal",
                    "workflow": "patch-proposal",
                    "state": "uncertain",
                    "steps": [{"state": "uncertain"}],
                },
                {
                    "id": "F-test-queued",
                    "workflow": "patch-proposal",
                    "state": "test_queued",
                },
                {"id": "F-testing", "workflow": "patch-proposal", "state": "testing"},
                {
                    "id": "F-proposal-approval",
                    "workflow": "patch-proposal",
                    "state": "awaiting_approval",
                },
                {
                    "id": "F-implementation-approval",
                    "workflow": "python-implementation",
                    "state": "awaiting_approval",
                },
            ],
            "private_field": "never projected",
        }
        client = SimpleNamespace(
            FactoryError=ValueError,
            snapshot=Mock(return_value=snapshot),
            call=Mock(return_value={}),
        )

        def action(name, *, expected=generation, **payload):
            request = {"action": name, "payload": payload}
            if expected is not None:
                request["generation"] = expected
            return owner.live_factory_action(json.dumps(request), check=check)

        with patch.object(
            attach, "_factory_client", return_value=client
        ) as factory_client:
            self.assertEqual(
                owner.live_factory_snapshot(check=check), {"factory": None}
            )
            factory_client.assert_not_called()
            owner._factory_local = True
            factory_client.return_value = None
            self.assertEqual(
                owner.live_factory_snapshot(check=check), {"factory": None}
            )
            self.assertEqual(action("pause_queue"), {"status": "unavailable"})
            factory_client.return_value = client
            value = owner.live_factory_snapshot(check=check)["factory"]
            client.snapshot.assert_called_once_with(wid, state_root=box.state_root())
            self.assertEqual(value["generation"], generation)
            self.assertNotIn("approve_edit", value["capabilities"])
            self.assertNotIn("test_edit", value["capabilities"])
            self.assertNotIn("private_field", value)
            self.assertTrue(value["runs"][0]["cancel_requested"])
            self.assertEqual(value["runs"][1]["reason"], "outcome")
            client.call.assert_not_called()

            client.snapshot.return_value = {**snapshot, "workspace_id": "0" * 32}
            self.assertEqual(
                owner.live_factory_snapshot(check=check), {"factory": None}
            )
            self.assertEqual(
                action("start_review", base="main", head="topic", **models),
                {"status": "unavailable"},
            )
            client.snapshot.return_value = {**snapshot, "generation": None}
            self.assertEqual(
                owner.live_factory_snapshot(check=check), {"factory": None}
            )
            client.snapshot.return_value = snapshot
            self.assertEqual(
                action("reconcile_run", expected=None, run_id="F-check"),
                {"status": "refused"},
            )
            self.assertEqual(
                action("reconcile_run", expected="a" * 32, run_id="F-check"),
                {"status": "unavailable"},
            )
            self.assertEqual(
                action("start_review", base="main", head="topic", workspace_id=wid),
                {"status": "refused"},
            )
            self.assertEqual(
                action("start_review", base="main", head="topic"), {"status": "refused"}
            )
            self.assertEqual(action("pause_queue"), {"status": "refused"})
            self.assertEqual(
                action("cancel_run", run_id="F-running"), {"status": "refused"}
            )
            self.assertEqual(
                action("cancel_run", run_id="F-foreign"), {"status": "refused"}
            )
            self.assertEqual(
                action("reconcile_run", run_id="F-proposal"), {"status": "refused"}
            )
            self.assertEqual(
                action("approve_edit", run_id="F-proposal", digest="a" * 64),
                {"status": "refused"},
            )
            self.assertEqual(
                action(
                    "test_edit",
                    run_id="F-proposal",
                    digest="a" * 64,
                    image="sha256:" + "b" * 64,
                ),
                {"status": "refused"},
            )
            for run_id in ("F-test-queued", "F-testing", "F-proposal-approval"):
                self.assertEqual(
                    action("cancel_run", run_id=run_id), {"status": "refused"}
                )
            client.call.assert_not_called()
            self.assertEqual(
                action("cancel_run", run_id="F-implementation-approval"),
                {"status": "applied"},
            )
            client.call.assert_called_once_with(
                wid,
                "cancel_run",
                {"run_id": "F-implementation-approval"},
                state_root=box.state_root(),
                expected_generation=generation,
            )
            client.call.reset_mock()

            check.side_effect = [None, RuntimeError("Expired owner")]
            with self.assertRaises(RuntimeError):
                action("reconcile_run", run_id="F-check")
            client.call.assert_not_called()
            check.side_effect = None
            self.assertEqual(
                action("reconcile_run", run_id="F-check"), {"status": "applied"}
            )
            client.call.assert_called_once_with(
                wid,
                "reconcile_run",
                {"run_id": "F-check"},
                state_root=box.state_root(),
                expected_generation=generation,
            )
            self.assertEqual(
                action("start_review", base="main", head="topic", **models),
                {"status": "unconfirmed"},
            )
            client.call.return_value = {"run_id": "F-000000000000001a"}
            self.assertEqual(
                action("start_review", base="main", head="topic", **models),
                {"status": "applied", "run_id": "F-000000000000001a"},
            )
            client.call.assert_called_with(
                wid,
                "start_review",
                {"base": "main", "head": "topic", "source": "studio", **models},
                state_root=box.state_root(),
                expected_generation=generation,
            )
            changed = ValueError()
            changed.code = "models-changed"
            client.call.side_effect = changed
            self.assertEqual(
                action("start_review", base="main", head="topic", **models),
                {"status": "models-changed"},
            )

    def test_factory_catalog_is_scoped_and_checks_new_runs_without_rewriting_receipts(
        self,
    ):
        owner = self._make_owner()
        wid = owner.identity.workspace_id
        implementation, view, run = _implementation_fixture(wid)
        generation = view["generation"]
        default, reviewer = "fixture/shared", "fixture/independent"
        implementation.update(
            implementer=default, reviewer=reviewer, independent_reviewer=default
        )
        for step in run["steps"]:
            step["model"] = reviewer if step["id"] == "reviewer" else default
        review_id = "F-000000000000001a"
        refs = {"base": "main", "head": "topic"}
        review = {
            "id": review_id,
            "workflow": "diff-review",
            "workflow_version": 1,
            "source": "studio",
            **refs,
            "steps": [{"id": role, "model": default} for role in ("coder", "reviewer")],
            "stages": [
                {"id": stage, "depends_on": list(deps), "state": "queued"}
                for stage, deps in attach._FACTORY_REVIEW_STAGES.items()
            ],
        }
        view["workflows"].append(
            {
                "id": "diff-review",
                "version": 1,
                "models": {},
            }
        )
        view["runs"].append(review)
        rows = [
            {
                "model": default,
                "label": "Shared model",
                "variants": ["fast"],
                "private": "ignored",
            },
            {"model": reviewer, "label": "Independent model", "variants": []},
        ]
        live = {"workspace_id": wid, "generation": generation, "models": rows}
        key = generation + "." + "c" * 32
        review_inputs = {
            "workspace_id": wid,
            "request_key": key,
            **refs,
            "coder": default,
            "reviewer": default,
        }
        client = SimpleNamespace(
            FactoryError=factory_client.FactoryError,
            MODEL=factory_client.MODEL,
            snapshot=Mock(return_value=view),
            read_models=Mock(return_value=live),
            new_review_request_key=Mock(return_value=key),
            start_review_workflow=Mock(return_value={"run_id": review_id}),
            start_implementation_workflow=Mock(return_value={"run_id": run["id"]}),
        )
        check = Mock()

        def read(**scope):
            return owner.live_factory_models(
                json.dumps({"workspace_id": wid, "generation": generation, **scope}),
                check=check,
            )

        def action(name, payload):
            return owner.live_factory_action(
                json.dumps(
                    {
                        "action": name,
                        "generation": generation,
                        "payload": payload,
                    }
                ),
                check=check,
            )

        with patch.object(attach, "_factory_client", return_value=client):
            self.assertEqual(read(), {"catalog": None})
            owner._factory_local = True
            self.assertEqual(read(), {"catalog": None})
            view["capabilities"].append("model_catalog")
            self.assertEqual(read(workspace_id="0" * 32), {"catalog": None})
            self.assertEqual(read(generation="a" * 32), {"catalog": None})
            client.read_models.assert_not_called()
            self.assertEqual(
                read(),
                {
                    "catalog": {
                        **live,
                        "models": [
                            {"model": row["model"], "label": row["label"]}
                            for row in rows
                        ],
                    }
                },
            )
            client.read_models.assert_called_once_with(
                box, self.path, owner.data, expected_generation=generation
            )
            for malformed in (
                {**live, "workspace_id": "0" * 32},
                {**live, "generation": "a" * 32},
                {**live, "models": [rows[0], rows[0]]},
            ):
                client.read_models.return_value = malformed
                self.assertEqual(read(), {"catalog": None})
                self.assertEqual(
                    action("start_workflow", review_inputs),
                    {"status": "model-catalog-unavailable"},
                )
            client.start_review_workflow.assert_not_called()

            client.read_models.return_value = live
            self.assertEqual(
                action("start_workflow", review_inputs)["run_id"], review_id
            )
            client.start_review_workflow.assert_called_once_with(
                wid,
                **refs,
                coder=default,
                reviewer=default,
                source="studio",
                request_key=key,
                expected_generation=generation,
                state_root=box.state_root(),
            )
            self.assertEqual(
                action("start_implementation", implementation)["run_id"], run["id"]
            )
            self.assertEqual(
                client.start_implementation_workflow.call_args.kwargs["implementer"],
                default,
            )
            self.assertEqual(
                client.start_implementation_workflow.call_args.kwargs[
                    "independent_reviewer"
                ],
                default,
            )
            self.assertEqual(
                client.start_implementation_workflow.call_args.kwargs["reviewer"],
                reviewer,
            )

            client.read_models.return_value = {**live, "models": rows[1:]}
            self.assertEqual(
                action("start_workflow", review_inputs), {"status": "model-unavailable"}
            )
            self.assertEqual(
                action("start_implementation", implementation),
                {"status": "model-unavailable"},
            )
            client.start_implementation_workflow.assert_called_once()
            client.read_models.side_effect = factory_client.FactoryError("unavailable")
            self.assertEqual(read(), {"catalog": None})
            client.read_models.reset_mock()
            self.assertEqual(
                action("verify_workflow_start", review_inputs)["run_id"], review_id
            )
            client.read_models.assert_not_called()
            self.assertEqual(
                client.start_review_workflow.call_args_list[0],
                client.start_review_workflow.call_args_list[1],
            )

    def test_factory_workflow_start_and_verification_bind_the_original_inputs(self):
        owner = self._make_owner()
        owner._factory_local = True
        wid = owner.identity.workspace_id
        generation, replacement = "b" * 32, "c" * 32
        key = factory_client.new_review_request_key(generation)
        run_id = "F-000000000000001a"
        models = {"coder": "fixture/coder", "reviewer": "fixture/reviewer"}
        refs = {"base": "a" * 40, "head": "topic"}
        inputs = {**models, **refs}
        stages = [
            {
                "id": "pin-diff",
                "label": "Pin committed diff",
                "depends_on": [],
                "state": "queued",
            },
            {
                "id": "coder",
                "label": "Implementation reviewer",
                "depends_on": ["pin-diff"],
                "state": "queued",
            },
            {
                "id": "reviewer",
                "label": "Independent reviewer",
                "depends_on": ["pin-diff"],
                "state": "queued",
            },
            {
                "id": "collect-findings",
                "label": "Collect verified findings",
                "depends_on": ["coder", "reviewer"],
                "state": "queued",
            },
        ]
        run = {
            "id": run_id,
            "workflow": "diff-review",
            "workflow_version": 1,
            "source": "studio",
            "stages": stages,
            **refs,
            "steps": [{"id": role, "model": model} for role, model in models.items()],
        }
        workflow = {"id": "diff-review", "version": 1, "models": models}
        view = {
            "workspace_id": wid,
            "generation": generation,
            "ready": True,
            "paused": False,
            "capabilities": ["start_workflow", "start_review"],
            "workflows": [workflow],
            "runs": [run],
        }
        client = SimpleNamespace(
            FactoryError=factory_client.FactoryError,
            snapshot=Mock(return_value=view),
            start_review_workflow=Mock(return_value={"run_id": run_id}),
            call=Mock(),
        )
        check = Mock()

        def action(name="start_workflow", expected=generation, **changes):
            return owner.live_factory_action(
                json.dumps(
                    {
                        "action": name,
                        "generation": expected,
                        "payload": {
                            **inputs,
                            "request_key": key,
                            "workspace_id": wid,
                            **changes,
                        },
                    }
                ),
                check=check,
            )

        def applied(expected):
            return {
                "status": "applied",
                "run_id": run_id,
                "workspace_id": wid,
                "generation": expected,
                "request_key": key,
            }

        with patch.object(attach, "_factory_client", return_value=client):
            owner._factory_local = False
            self.assertEqual(action(), {"status": "unavailable"})
            owner._factory_local = True
            self.assertEqual(action(expected=replacement), {"status": "unavailable"})
            self.assertEqual(action(workspace_id="0" * 32), {"status": "refused"})
            self.assertEqual(
                action(request_key=replacement + key[32:]), {"status": "refused"}
            )
            self.assertEqual(
                action(reviewer="fixture/other"), {"status": "models-changed"}
            )
            client.start_review_workflow.assert_not_called()
            self.assertEqual(action(), applied(generation))
            client.start_review_workflow.assert_called_once_with(
                wid,
                **inputs,
                source="studio",
                request_key=key,
                expected_generation=generation,
                state_root=box.state_root(),
            )

            first = attach._factory_snapshot(client, wid, None)["runs"][0]
            self.assertEqual(first["workflow_version"], 1)
            self.assertEqual(first["stages"], stages)
            other_models = {**models, "reviewer": "fixture/other"}
            pinned_stages = [{**stages[0], "state": "complete"}, *stages[1:]]
            pinned = {**run, "head": "b" * 40, "stages": pinned_stages}
            after = {
                **view,
                "generation": replacement,
                "runs": [pinned],
                "workflows": [{**workflow, "models": other_models}],
            }
            client.snapshot.return_value = after
            self.assertEqual(action(expected=replacement), {"status": "refused"})
            self.assertEqual(
                action("verify_workflow_start", replacement), applied(replacement)
            )
            client.start_review_workflow.assert_called_with(
                wid,
                **inputs,
                source="studio",
                request_key=key,
                expected_generation=replacement,
                state_root=box.state_root(),
            )
            client.call.assert_not_called()

            for wrong in (
                {**pinned, "id": "F-000000000000001b"},
                {**pinned, "base": "0" * 40},
                {**pinned, "head": "not-pinned"},
                {**pinned, "source": "cli"},
                {**pinned, "workflow_version": 2},
                {**pinned, "stages": pinned_stages[:-1]},
                {**pinned, "steps": [*pinned["steps"], pinned["steps"][0]]},
                {
                    **pinned,
                    "steps": [
                        {"id": role, "model": model}
                        for role, model in other_models.items()
                    ],
                },
            ):
                with self.subTest(wrong=wrong):
                    client.snapshot.return_value = {**after, "runs": [wrong]}
                    self.assertEqual(
                        action("verify_workflow_start", replacement),
                        {"status": "unconfirmed"},
                    )
            client.snapshot.side_effect = [view, after]
            self.assertEqual(action(), {"status": "unavailable"})
            client.snapshot.side_effect = None
            client.snapshot.return_value = after
            for code in ("request-conflict", "receipt-expired", "unverified"):
                client.start_review_workflow.side_effect = factory_client.FactoryError(
                    code
                )
                status = "unconfirmed" if code == "unverified" else code
                self.assertEqual(
                    action("verify_workflow_start", replacement), {"status": status}
                )
            client.start_review_workflow.side_effect = None
            check.side_effect = [None, None, RuntimeError("Expired owner")]
            with self.assertRaises(RuntimeError):
                action("verify_workflow_start", replacement)

    def test_factory_workflow_projection_keeps_legacy_and_filters_bad_dependencies(
        self,
    ):
        wid = "a" * 32
        stages = [
            {
                "id": "pin-diff",
                "label": "Pin",
                "depends_on": [],
                "state": "failed",
                "private": "ignored",
            },
            {
                "id": "coder",
                "label": "Coder",
                "depends_on": ["pin-diff"],
                "state": "blocked",
            },
            {
                "id": "reviewer",
                "label": "Reviewer",
                "depends_on": ["pin-diff"],
                "state": "blocked",
            },
            {
                "id": "collect-findings",
                "label": "Collect",
                "depends_on": ["coder", "reviewer"],
                "state": "blocked",
            },
        ]
        review = {
            "id": "F-000000000000001a",
            "workflow": "diff-review",
            "steps": [{"id": "coder"}],
        }
        client = SimpleNamespace(
            FactoryError=ValueError,
            snapshot=Mock(
                return_value={
                    "workspace_id": wid,
                    "generation": "b" * 32,
                    "ready": True,
                    "paused": False,
                    "capabilities": [],
                    "runs": [
                        review,
                        {**review, "workflow_version": 1, "stages": stages},
                        {
                            **review,
                            "workflow_version": 1,
                            "stages": [
                                *stages[:-1],
                                {**stages[-1], "depends_on": ["reviewer"]},
                            ],
                        },
                    ],
                }
            ),
        )
        legacy, valid, malformed = attach._factory_snapshot(client, wid, None)["runs"]
        self.assertNotIn("stages", legacy)
        self.assertEqual(legacy["steps"][0]["id"], "coder")
        self.assertEqual(valid["stages"][-1]["state"], "blocked")
        self.assertNotIn("private", valid["stages"][0])
        self.assertEqual(malformed["stages"], [])
        self.assertEqual(malformed["steps"], legacy["steps"])

    def test_factory_implementation_start_checks_inputs_and_keeps_goal_out_of_receipts(
        self,
    ):
        owner = self._make_owner()
        wid = owner.identity.workspace_id
        inputs, view, run = _implementation_fixture(wid)
        generation = view["generation"]
        key = generation + "." + "c" * 32
        client = SimpleNamespace(
            FactoryError=factory_client.FactoryError,
            MODEL=factory_client.MODEL,
            new_review_request_key=Mock(return_value=key),
            snapshot=Mock(return_value=view),
            start_implementation_workflow=Mock(return_value={"run_id": run["id"]}),
        )
        check = Mock()

        def action(name="start_implementation", expected=generation, **changes):
            return owner.live_factory_action(
                json.dumps(
                    {
                        "action": name,
                        "generation": expected,
                        "payload": {**inputs, **changes},
                    }
                ),
                check=check,
            )

        with patch.object(attach, "_factory_client", return_value=client):
            self.assertEqual(action(), {"status": "unavailable"})
            owner._factory_local = True
            self.assertEqual(action(expected="c" * 32), {"status": "unavailable"})
            for changes in (
                {"base": "main"},
                {"path": "../example.py"},
                {"goal": "é" * 513},
                {"goal": "bad\0goal"},
                {"image": "python:latest"},
                {"workspace_id": "0" * 32},
            ):
                with self.subTest(changes=changes):
                    self.assertEqual(
                        action(**changes), {"status": "implementation-invalid"}
                    )
            self.assertEqual(
                action(reviewer=inputs["implementer"] + "#variant"),
                {"status": "implementation-models-required"},
            )
            self.assertEqual(action("verify_workflow_start"), {"status": "refused"})
            self.assertEqual(action(request_key=key), {"status": "refused"})
            for spec in (
                [],
                [{**view["workflows"][0], "version": 2}],
                [{**view["workflows"][0], "model_roles": ["implementer", "reviewer"]}],
            ):
                client.snapshot.return_value = {**view, "workflows": spec}
                self.assertEqual(action(), {"status": "refused"})
            client.start_implementation_workflow.assert_not_called()
            client.new_review_request_key.assert_not_called()

            client.snapshot.return_value = view
            self.assertEqual(
                action(),
                {
                    "status": "applied",
                    "run_id": run["id"],
                    "workspace_id": wid,
                    "generation": generation,
                },
            )
            client.start_implementation_workflow.assert_called_once_with(
                wid,
                **{
                    name: value
                    for name, value in inputs.items()
                    if name != "workspace_id"
                },
                source="studio",
                request_key=key,
                expected_generation=generation,
                state_root=box.state_root(),
            )
            client.new_review_request_key.assert_called_once_with(generation)
            client.snapshot.side_effect = [view, {**view, "generation": "c" * 32}]
            self.assertEqual(action(), {"status": "unavailable"})
            client.snapshot.side_effect = None
            for other_run in (
                {**run, "base": "0" * 40},
                {**run, "path": "pkg/other.py"},
                {**run, "test_image": "sha256:" + "0" * 64},
                {
                    **run,
                    "steps": [
                        {**step, "model": "fixture/other"} for step in run["steps"]
                    ],
                },
            ):
                client.snapshot.return_value = {**view, "runs": [other_run]}
                self.assertEqual(action(), {"status": "unconfirmed"})
            client.snapshot.return_value = view
            client.start_implementation_workflow.reset_mock()
            client.start_implementation_workflow.side_effect = (
                factory_client.FactoryError("unverified")
            )
            self.assertEqual(action(), {"status": "unconfirmed"})
            client.start_implementation_workflow.assert_called_once()

    def test_factory_implementation_projects_metadata_and_completed_reviewer_findings_only(
        self,
    ):
        owner = self._make_owner()
        owner._factory_local = True
        wid = owner.identity.workspace_id
        inputs, view, run = _implementation_fixture(wid)
        generation = view["generation"]
        client = SimpleNamespace(
            FactoryError=factory_client.FactoryError,
            snapshot=Mock(return_value=view),
            read_findings=Mock(),
        )
        check = Mock()
        deadline = monotonic() + 10

        def read(role, expected=generation):
            return owner.live_factory_findings(
                json.dumps(
                    {
                        "run_id": run["id"],
                        "role": role,
                        "generation": expected,
                    }
                ),
                deadline=deadline,
                check=check,
            )

        with (
            patch.object(attach, "_factory_client", return_value=client),
            patch.object(owner, "api_request") as native,
        ):
            snapshot = owner.live_factory_snapshot(check=check)["factory"]
            projected = snapshot["runs"][0]
            self.assertEqual(
                snapshot["capabilities"],
                ["start_workflow", "finding_target", "start_implementation"],
            )
            self.assertTrue(projected["patch_available"])
            self.assertEqual(projected["stages"][3]["outcome"], "accepted")
            self.assertEqual(projected["stages"][-1]["state"], "awaiting_approval")
            self.assertNotIn("goal", projected)
            self.assertNotIn("patch", projected)
            for name, payload in (
                ("inspect_edit", {"run_id": run["id"]}),
                ("approve_edit", {"run_id": run["id"], "digest": run["digest"]}),
            ):
                self.assertEqual(
                    owner.live_factory_action(
                        json.dumps(
                            {
                                "action": name,
                                "generation": generation,
                                "payload": payload,
                            }
                        ),
                        deadline=deadline,
                        check=check,
                    ),
                    {"status": "refused"},
                )
            unsafe = {**run["stages"][3], "outcome": inputs["goal"]}
            stages = [*run["stages"][:3], unsafe, *run["stages"][4:]]
            client.snapshot.return_value = {**view, "runs": [{**run, "stages": stages}]}
            self.assertNotIn(
                "outcome",
                owner.live_factory_snapshot(check=check)["factory"]["runs"][0][
                    "stages"
                ][3],
            )
            for reason, projected_reason in (
                *((name, name) for name in ("candidate", "artifact", "test")),
                (inputs["goal"], ""),
            ):
                client.snapshot.return_value = {
                    **view,
                    "runs": [{**run, "state": "failed", "reason": reason}],
                }
                self.assertEqual(
                    owner.live_factory_snapshot(check=check)["factory"]["runs"][0][
                        "reason"
                    ],
                    projected_reason,
                )
            client.snapshot.return_value = view
            for role in ("coder", "plan", "implement", "other"):
                self.assertEqual(read(role), {"finding": None})
            self.assertEqual(read("reviewer", "c" * 32), {"finding": None})
            client.read_findings.assert_not_called()
            for role in ("reviewer", "independent_reviewer"):
                finding = {
                    "run_id": run["id"],
                    "role": role,
                    "session_id": "ses_" + role,
                    "model": inputs[role],
                    "text": "Verified reviewer notes <literal>",
                    "truncated": False,
                }
                client.read_findings.return_value = finding
                self.assertEqual(
                    read(role),
                    {
                        "workspace_id": wid,
                        "generation": generation,
                        "finding": finding,
                        "can_open": False,
                    },
                )
                client.read_findings.assert_called_with(
                    box,
                    self.path,
                    owner.data,
                    run["id"],
                    role,
                    expected_generation=generation,
                )
                self.assertEqual(
                    owner.live_factory_action(
                        json.dumps(
                            {
                                "action": "open_finding_session",
                                "generation": generation,
                                "payload": {
                                    "run_id": run["id"],
                                    "role": role,
                                    "session_id": finding["session_id"],
                                },
                            }
                        ),
                        deadline=deadline,
                        check=check,
                    ),
                    {"status": "unavailable"},
                )
            native.assert_not_called()
            client.read_findings.reset_mock()
            steps = [
                {**step, "state": "running"} if step["id"] == "reviewer" else step
                for step in run["steps"]
            ]
            client.snapshot.return_value = {**view, "runs": [{**run, "steps": steps}]}
            self.assertEqual(read("reviewer"), {"finding": None})
            client.read_findings.assert_not_called()

    def test_factory_findings_and_native_open_require_the_exact_current_step(self):
        owner = self._make_owner()
        generation = "b" * 32
        run_id = "F-000000000000001a"
        session_id = "ses_factory_review"
        step = {
            "id": "coder",
            "state": "complete",
            "session_id": session_id,
            "model": "fixture/coder",
        }
        run = {
            "id": run_id,
            "workflow": "diff-review",
            "state": "failed",
            "steps": [step],
        }
        snapshot = {
            "workspace_id": owner.identity.workspace_id,
            "generation": generation,
            "ready": True,
            "paused": False,
            "capabilities": ["finding_target"],
            "runs": [run],
        }
        finding = {
            "run_id": run_id,
            "role": "coder",
            "session_id": session_id,
            "model": step["model"],
            "text": "Keep <fixture> literal.\nSecond line.",
            "truncated": False,
        }
        client = SimpleNamespace(
            FactoryError=ValueError,
            snapshot=Mock(return_value=snapshot),
            read_findings=Mock(return_value=finding),
        )
        deadline = monotonic() + 10
        check = Mock()
        params = {"run_id": run_id, "role": "coder", "generation": generation}
        native_root = {
            "id": session_id,
            "location": {"directory": owner.workdir},
            "time": {"created": 1, "updated": 2},
            "projectID": "project",
        }

        def read(**changes):
            return owner.live_factory_findings(
                json.dumps({**params, **changes}),
                deadline=deadline,
                check=check,
            )

        def open_session(sid):
            return owner.live_factory_action(
                json.dumps(
                    {
                        "action": "open_finding_session",
                        "generation": generation,
                        "payload": {
                            "run_id": run_id,
                            "role": "coder",
                            "session_id": sid,
                        },
                    }
                ),
                deadline=deadline,
                check=check,
            )

        metadata = {"available": True, "generation": "b" * 32, "ownerClient": "c" * 32}
        with (
            patch.object(attach, "_factory_client", return_value=client),
            patch.object(attach.ui_state, "_metadata", return_value=metadata),
            patch.object(
                attach.ui_state, "request_tab_action", return_value=True
            ) as open_tab,
            patch.object(
                owner, "api_request", return_value={"data": native_root}
            ) as native,
        ):
            missing = {"finding": None}
            self.assertEqual(read(), missing)
            owner._factory_local = True
            for changes in (
                {"role": "reviewer"},
                {"role": []},
                {"generation": "c" * 32},
                {"run_id": "F-000000000000001b"},
                {"workspace_id": "0" * 32},
            ):
                with self.subTest(changes=changes):
                    self.assertEqual(read(**changes), missing)
            for replacement in (
                None,
                {**snapshot, "workspace_id": "0" * 32},
                {**snapshot, "capabilities": []},
                {**snapshot, "runs": [{**run, "workflow": "patch-proposal"}]},
                {
                    **snapshot,
                    "runs": [{**run, "steps": [{**step, "state": "running"}]}],
                },
            ):
                client.snapshot.return_value = replacement
                self.assertEqual(read(), missing)
            client.read_findings.assert_not_called()

            client.snapshot.return_value = snapshot
            self.assertEqual(
                read(),
                {
                    "workspace_id": owner.identity.workspace_id,
                    "generation": generation,
                    "finding": finding,
                    "can_open": True,
                },
            )
            client.read_findings.assert_called_once_with(
                box,
                self.path,
                owner.data,
                run_id,
                "coder",
                expected_generation=generation,
            )
            for changes in (
                {"role": "reviewer"},
                {"session_id": "ses_foreign"},
                {"run_id": "F-000000000000001b"},
                {"model": "fixture/other"},
            ):
                client.read_findings.return_value = {**finding, **changes}
                self.assertEqual(read(), missing)

            def replace_coordinator(*_args, **_kwargs):
                client.snapshot.return_value = {**snapshot, "generation": "c" * 32}
                return finding

            client.read_findings.side_effect = replace_coordinator
            self.assertEqual(read(), missing)
            self.assertEqual(open_session(session_id), {"status": "unavailable"})

            client.snapshot.return_value = snapshot
            client.read_findings.side_effect = ValueError("offline fixture")
            self.assertEqual(read(), missing)
            client.read_findings.side_effect = None
            client.read_findings.return_value = finding
            check.side_effect = [None, None, RuntimeError("Expired owner")]
            with self.assertRaises(RuntimeError):
                read()
            check.side_effect = None

            self.assertEqual(open_session("ses_foreign"), {"status": "unavailable"})
            native.return_value = {
                "data": {**native_root, "location": {"directory": "/other"}}
            }
            self.assertFalse(read()["can_open"])
            self.assertEqual(open_session(session_id), {"status": "unavailable"})
            native.side_effect = box.BoxError("Native open eligibility probe failed")
            result = read()
            self.assertEqual(result["finding"], finding)
            self.assertFalse(result["can_open"])
            open_tab.assert_not_called()
            native.side_effect = None
            native.return_value = {"data": native_root}
            self.assertEqual(open_session(session_id), {"status": "accepted"})
            self.assertEqual(
                open_tab.call_args.args[:4],
                (metadata, owner.workdir, "open", session_id),
            )

    def test_factory_proposal_projection_only_admits_bounded_metadata(self):
        proposal = {
            "id": "F-0000000000000001",
            "workflow": "patch-proposal",
            "path": "pkg/example.py",
            "digest": "ab" * 32,
            "patch_available": True,
            "test_image": "sha256:" + "cd" * 32,
            "test_result": "passed",
            "prompt": "private prompt",
            "candidate": "private candidate",
            "source_text": "private source",
            "steps": [{"label": "Independent reviewer", "output": "private output"}],
        }
        wid = "a" * 32
        snapshot = {
            "workspace_id": wid,
            "generation": "b" * 32,
            "ready": True,
            "paused": False,
            "capabilities": [],
            "runs": [proposal, {**proposal, "workflow": "diff-review"}],
        }
        client = SimpleNamespace(
            FactoryError=ValueError, snapshot=lambda *_a, **_kw: snapshot
        )
        projected, review = attach._factory_snapshot(client, wid, None)["runs"]
        self.assertEqual(projected["path"], proposal["path"])
        self.assertEqual(projected["digest"], proposal["digest"])
        self.assertIs(projected["patch_available"], True)
        self.assertEqual(projected["test_image"], proposal["test_image"])
        self.assertEqual(projected["test_result"], "passed")
        self.assertEqual(projected["steps"][0]["label"], "Independent reviewer")
        self.assertNotIn("private", json.dumps(projected))
        self.assertTrue(
            {
                "path",
                "digest",
                "patch_available",
                "test_image",
                "test_result",
            }.isdisjoint(review)
        )

        for path, digest, image, result in (
            ("x" * 257, "A" * 64, "sha256:" + "A" * 64, "Passed"),
            ("é" * 129, "a" * 64 + "\n", "sha256:" + "a" * 64 + "\n", "passed\n"),
            ("pkg/\x1bfixture.py", "a" * 63, "repo/example:tag", "succeeded"),
            (None, 1, None, ["passed"]),
        ):
            with self.subTest(path=path, digest=digest, image=image, result=result):
                proposal.update(
                    path=path,
                    digest=digest,
                    patch_available=1,
                    test_image=image,
                    test_result=result,
                )
                run = attach._factory_snapshot(client, wid, None)["runs"][0]
                self.assertEqual(run["path"], "")
                self.assertEqual(run["digest"], "")
                self.assertIs(run["patch_available"], False)
                self.assertEqual(run["test_image"], "")
                self.assertEqual(run["test_result"], "")

    def test_resolve_session_accepts_explicit_eligible_root_without_fallback(self):
        owner = self._make_owner()
        ident = "ses_explicit"
        with (
            patch.object(owner, "_reported_tui_tabs") as live,
            patch.object(owner, "_saved_tui_tabs") as saved,
            patch.object(
                service,
                "api",
                return_value={"data": _native_root(ident, owner.workdir)},
            ) as request,
        ):
            self.assertEqual(owner.resolve_session(ident), ident)
        live.assert_not_called()
        saved.assert_not_called()
        request.assert_called_once()
        self.assertEqual(request.call_args.args[3:5], ("GET", f"/api/session/{ident}"))

    def test_resolve_session_refuses_ineligible_explicit_metadata(self):
        owner = self._make_owner()
        ident = "ses_explicit"
        root = _native_root(ident, owner.workdir)
        for reason, row in (
            ("missing metadata", {"id": ident}),
            ("malformed project ID", {**root, "projectID": "bad project"}),
            ("malformed time", {**root, "time": {"created": 1, "updated": True}}),
            ("wrong ID", {**root, "id": "ses_other"}),
            ("wrong location", {**root, "location": {"directory": "/other/project"}}),
            ("child", {**root, "parentID": "ses_parent"}),
            ("archived", {**root, "time": {**root["time"], "archived": 0}}),
        ):
            with (
                self.subTest(reason=reason),
                patch.object(owner, "_reported_tui_tabs") as tabs,
                patch.object(service, "api", return_value={"data": row}) as request,
            ):
                with self.assertRaises(attach.AttachedStudioError):
                    owner.resolve_session(ident)
                tabs.assert_not_called()
                request.assert_called_once()
                self.assertEqual(
                    request.call_args.args[3:5], ("GET", f"/api/session/{ident}")
                )

    def test_resolve_session_prefers_verified_live_tab_over_eligible_owner(self):
        owner = self._make_owner()
        remembered = self.connection["session"]
        active = "ses_live_active"
        first = "ses_live_first"
        for directory, expected in ((owner.workdir, active), ("/other/project", first)):
            details = {
                f"/api/session/{remembered}": _native_root(remembered, owner.workdir),
                f"/api/session/{active}": _native_root(active, directory),
                f"/api/session/{first}": _native_root(first, owner.workdir),
            }
            live = ui_state.Snapshot("valid", tabs=(first, active), activeRoot=active)

            def api(_b, _d, _c, method, path, payload=None, *, timeout=None):
                return {"data": details[path]}

            with (
                self.subTest(expected=expected),
                patch.object(owner, "_reported_tui_tabs", return_value=live),
                patch.object(owner, "_saved_tui_tabs") as saved,
                patch.object(service, "api", side_effect=api) as request,
            ):
                self.assertEqual(owner.resolve_session(), expected)
            saved.assert_not_called()
            self.assertNotIn(
                f"/api/session/{remembered}",
                [call.args[4] for call in request.call_args_list],
            )

    def test_resolve_session_uses_remembered_then_saved_when_live_is_unavailable(self):
        owner = self._make_owner()
        remembered = self.connection["session"]
        tab = "ses_saved_tab"
        for directory, expected in (
            (owner.workdir, remembered),
            ("/other/project", tab),
        ):
            details = {
                f"/api/session/{remembered}": _native_root(remembered, directory),
                f"/api/session/{tab}": _native_root(tab, owner.workdir),
            }

            def api(_b, _d, _c, method, path, payload=None, *, timeout=None):
                return {"data": details[path]}

            with (
                self.subTest(expected=expected),
                patch.object(owner, "_reported_tui_tabs", return_value=None),
                patch.object(
                    owner, "_saved_tui_tabs", return_value=([tab], "saved", None)
                ) as saved,
                patch.object(service, "api", side_effect=api),
            ):
                self.assertEqual(owner.resolve_session(), expected)
            self.assertEqual(saved.call_count, int(expected == tab))

    def test_resolve_session_does_not_restore_saved_tabs_after_verified_empty_report(
        self,
    ):
        owner = self._make_owner()
        owner._connection["session"] = None
        with (
            patch.object(
                owner, "_reported_tui_tabs", return_value=ui_state.Snapshot("valid")
            ),
            patch.object(owner, "_saved_tui_tabs") as saved,
            patch.object(service, "api", return_value={"data": []}),
        ):
            self.assertIsNone(owner.resolve_session())
        saved.assert_not_called()

    def test_resolve_session_checks_recent_details_after_stale_owner_session(self):
        owner = self._make_owner()
        remembered = self.connection["session"]
        archived = "ses_archived_recent"
        fresh = "ses_fresh_recent"
        summaries = [_native_root(ident, owner.workdir) for ident in (archived, fresh)]

        for directory, expected in ((owner.workdir, fresh), ("/other/project", None)):
            details = {
                f"/api/session/{remembered}": _native_root(
                    remembered, "/other/project"
                ),
                f"/api/session/{archived}": {
                    **summaries[0],
                    "time": {**summaries[0]["time"], "archived": 1},
                },
                f"/api/session/{fresh}": _native_root(fresh, directory),
            }

            def api(_b, _d, _c, method, path, payload=None, *, timeout=None):
                if path.startswith("/api/session?"):
                    return {
                        "data": summaries,
                        "cursor": {"next": None, "previous": None},
                    }
                return {"data": details[path]}

            with (
                self.subTest(expected=expected),
                patch.object(owner, "_reported_tui_tabs", return_value=None),
                patch.object(
                    owner, "_saved_tui_tabs", return_value=([], "missing", None)
                ),
                patch.object(service, "api", side_effect=api) as request,
            ):
                self.assertEqual(owner.resolve_session(), expected)
                targets = [call.args[4] for call in request.call_args_list]
                self.assertEqual(len(targets), 4)
                self.assertEqual(
                    [call.args[3] for call in request.call_args_list], ["GET"] * 4
                )
                self.assertEqual(targets[0], f"/api/session/{remembered}")
                self.assertTrue(targets[1].startswith("/api/session?"))
                self.assertIn("parentID=null", targets[1])
                self.assertIn("archived=false", targets[1])
                self.assertEqual(
                    targets[2:], [f"/api/session/{archived}", f"/api/session/{fresh}"]
                )

    def test_live_studio_omits_backup_restore_brokers(self):
        self.assertFalse(hasattr(attach, "AttachedWorkspaceActions"))
        self.assertFalse(hasattr(attach, "PendingOwnedBackup"))

    def test_tab_status_distinguishes_empty_saved_missing_and_unavailable(self):
        owner = self._make_owner()
        for snapshot, expected in (
            (native_tabs.Snapshot("valid"), ([], "saved", None)),
            (
                native_tabs.Snapshot("valid", ("ses_saved",)),
                (["ses_saved"], "saved", None),
            ),
            (native_tabs.Snapshot("missing", reason="absent"), ([], "missing", None)),
            (
                native_tabs.Snapshot("invalid", reason="transport"),
                ([], "unavailable", None),
            ),
        ):
            with (
                self.subTest(snapshot=snapshot),
                patch.object(attach.ui_state, "_metadata", return_value=None),
                patch.object(native_tabs, "inspect", return_value=snapshot),
            ):
                self.assertEqual(owner._open_tui_tabs(), expected)

    def test_container_png_reader_checks_container_identity_before_and_after(self):
        owner = self._make_owner()
        path = "/var/tmp/synthetic-report/shot.png"
        original = (self.cid, self.started_at)

        def execute(command, gate, **options):
            with gate():
                self.assertEqual(
                    command[:8],
                    [
                        "podman",
                        "--remote=false",
                        "exec",
                        "-i",
                        "--workdir",
                        "/",
                        self.cid,
                        "/usr/bin/python3",
                    ],
                )
                self.assertEqual(command[-1], "--studio-png")
                self.assertEqual(
                    json.loads(options["input"]), {"path": path, "roots": []}
                )
                self.assertEqual(options["output_limits"], (4 * 1024 * 1024, 4096))
                self.assertNotIn(self.connection["password"], " ".join(command))
                return SimpleNamespace(returncode=0, stdout=b"synthetic snapshot")

        for after in (original, (self.cid, "2026-12-13T00:01:00Z")):
            with (
                self.subTest(same_container_start=after == original),
                patch.object(
                    web_named_protocol,
                    "_running_instance",
                    side_effect=[original, after],
                ) as inspect,
                patch.object(history_recovery, "run_admitted", side_effect=execute),
            ):
                if after == original:
                    self.assertEqual(
                        owner.read_container_png(path), b"synthetic snapshot"
                    )
                else:
                    with self.assertRaises(attach.AttachedStudioError):
                        owner.read_container_png(path)
                self.assertEqual(inspect.call_count, 2)

    def test_container_png_reader_requires_a_verified_private_home_mount(self):
        owner = self._make_owner()
        home = self.data["home"]
        path = f"{home}/images/shot.png"
        mounts = {
            "roots": [owner.workdir, home],
            "identities": [["1", "2"], ["1", "3"]],
        }
        original = (self.cid, self.started_at)

        def execute(command, gate, **options):
            with gate():
                self.assertEqual(json.loads(options["input"]), {"path": path, **mounts})
                return SimpleNamespace(returncode=0, stdout=b"synthetic snapshot")

        for binding, expected in (
            (None, None),
            (("a" * 64, mounts), None),
            ((self.cid, mounts), b"synthetic snapshot"),
        ):
            with (
                self.subTest(binding=binding),
                patch.object(
                    file_preview, "client_binding", return_value=binding
                ) as checked,
                patch.object(
                    web_named_protocol, "_running_instance", return_value=original
                ),
                patch.object(
                    history_recovery, "run_admitted", side_effect=execute
                ) as reader,
            ):
                self.assertEqual(owner.read_container_png(path), expected)
                self.assertEqual(checked.call_args.args[1]["container"], self.cid)
                self.assertFalse(checked.call_args.kwargs["notify"])
                self.assertEqual(reader.call_count, int(expected is not None))

    def test_dual_reservations_supports_explicit_manager_port(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        allocation = ports.DualReservations(manager_port=port)
        try:
            pair = allocation.take()
            self.assertIsNotNone(pair)
            self.assertEqual(pair.manager.address[1], port)
            self.assertNotEqual(pair.native.address[1], port)
        finally:
            allocation.close()

    def test_studio_tab_icon_is_in_the_page_and_its_policy_allows_it(self):
        mark = ElementTree.parse(Path(page.__file__).with_name("oc-box-mark.svg"))
        expected = [(child.tag, child.attrib) for child in mark.getroot()]
        allocation = ports.DualReservations()
        try:
            pair = allocation.take()
            selected = selected_session(pair.native.origin, "ses_live_root", "/project")
            live = {"chat": True, "selected": selected, "auto_panels": True}
            for options, images in (
                ({}, b"img-src data:;"),
                (live, b"img-src 'self' blob: data:;"),
            ):
                loaded = page.load(pair, **options)
                head, _, body = loaded.html.partition(b"\r\n\r\n")
                self.assertIn(images, head)
                self.assertIn(b"<title>oc-box Studio manager</title>", body)
                link = re.search(
                    rb'<link rel="icon" type="image/svg\+xml" '
                    rb'href="data:image/svg\+xml;base64,([A-Za-z0-9+/=]+)">',
                    body,
                )
                icon = ElementTree.fromstring(base64.b64decode(link[1]))
                self.assertEqual([(c.tag, c.attrib) for c in icon], expected)
                self.assertNotIn(b"data:", loaded.frame_policy)
        finally:
            allocation.close()

    def test_page_load_emits_auto_panels_reattach_and_live_operations_markers(self):
        allocation = ports.DualReservations()
        try:
            pair = allocation.take()
            selected = selected_session(pair.native.origin, "ses_live_root", "/project")
            loaded = page.load(
                pair,
                settings=True,
                selected=selected,
                chat=True,
                terminal=True,
                auto_panels=True,
                single_lifetime_terminal=False,
                live_operations=True,
            )
            self.assertTrue(loaded.live_terminal)
            self.assertIn(b'data-auto-panels="true"', loaded.html)
            self.assertIn(b'data-reattach="true"', loaded.html)
            self.assertIn(
                b'<div id="studio-status" hidden data-live-operations="true">',
                loaded.html,
            )
            self.assertNotIn(b"studio-open-chat", loaded.html)
            self.assertNotIn(b"studio-open-stock", loaded.html)
            self.assertNotIn(b"studio-view-status", loaded.html)
            self.assertIn(b"style-src 'self';", loaded.html)
            self.assertIn(b"/oc-box/studio/web_manager_studio.css", loaded.html)
            self.assertIn(b"/oc-box/studio/web_studio_transcript.css", loaded.html)
            self.assertIn(b"/oc-box/studio/web_studio_composer.css", loaded.html)
            self.assertIsNotNone(loaded.studio_style)
            self.assertIsNotNone(loaded.chat_transcript_style)
            self.assertIsNotNone(loaded.chat_composer_style)
            self.assertIsNotNone(loaded.terminal_assets)
            self.assertIsNotNone(loaded.settings_panel)
            self.assertIsNotNone(loaded.chat_composer)
        finally:
            allocation.close()

    def test_run_live_studio_real_controlling_pty_enter_and_eof(self):
        import fcntl
        import os
        import pty
        import select
        import subprocess
        import sys
        import termios
        from pathlib import Path

        repo_src = str(Path(__file__).resolve().parents[1] / "src")
        child_script = f"""
import sys
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from time import monotonic

sys.path.insert(0, {repo_src!r})
import oc_box.web_studio_attach as attach
import oc_box.web_manager_owner as owners

class FakeCoordinator:
    def start(self):
        return True
    def _live(self):
        return True

class FakeState:
    def __init__(self):
        self.coordinator = FakeCoordinator()
        self._expires = monotonic() + 30
        self._reads = SimpleNamespace(
            expect_attached_review=lambda: True,
            finish_attached_review=lambda _g: True,
        )
    def take_invitation(self):
        return b"1234567890abcdef"
    def _review_ready(self):
        return False
    def _chat_ready(self):
        return False
    def close(self):
        pass

class FakeTransport:
    def __init__(self, owner, alloc, pair):
        pass
    def bind(self, **kwargs):
        return FakeState()

class FakeAttached:
    def __init__(self, *args, **kwargs):
        self.data = {{"id": "w1", "project": "/tmp/demo"}}
        self.owning = False
    def resolve_session(self, requested):
        return "ses_pty_test"
    def close(self):
        pass

with patch.object(attach, "AttachedStudioOwner", FakeAttached), \\
     patch.object(attach.pairing, "OriginalPairTransport", FakeTransport), \\
     patch.object(owners, "_foreground", return_value=True):
    code = attach.run_live_studio(
        SimpleNamespace(), Path("/tmp/w1"), {{"id": "w1"}}, {{"url": "http://127.0.0.1:1"}},
        owning=False, no_open=True,
    )
    assert code == 0, code
"""
        for label, send_bytes in (("enter", b"\n"), ("eof", b"\x04")):
            with self.subTest(disconnect=label):
                master, slave = pty.openpty()

                def preexec():
                    os.setsid()
                    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

                env = {k: v for k, v in os.environ.items() if k != "OC_BOX_CONTAINER"}
                proc = subprocess.Popen(
                    [sys.executable, "-B", "-c", child_script],
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    env=env,
                    preexec_fn=preexec,
                    close_fds=True,
                )
                os.close(slave)
                output = bytearray()
                sent = False
                try:
                    deadline = monotonic() + 15
                    while monotonic() < deadline:
                        r, _, _ = select.select([master], [], [], 0.1)
                        if r:
                            try:
                                chunk = os.read(master, 4096)
                            except OSError:
                                break
                            if not chunk:
                                break
                            output.extend(chunk)
                            if (
                                not sent
                                and b"Press Enter or Ctrl-C to disconnect." in output
                            ):
                                os.write(master, send_bytes)
                                sent = True
                        if proc.poll() is not None:
                            break
                    rc = proc.wait(timeout=5)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
                    os.close(master)
                text = output.decode("utf-8", errors="replace")
                self.assertEqual(rc, 0, text)
                self.assertTrue(sent, text)
                self.assertIn(
                    "oc-box Studio (attached, workspace w1, session ses_pty_test):",
                    text,
                )
                self.assertIn("/studio#", text)
                self.assertNotIn("Traceback", text)

    def test_stdlib_terminal_fallback_works_without_pyte(self):
        from oc_box import tui_terminal, web_manager_terminal_view as tv

        emu = tv._StdlibTerminalEmulator(20, 4)
        emu.feed(b"\x1b[32mhello\x1b[0m \x1b[1mworld\x1b[0m\r\nline2\x1b[K")
        row0 = "".join(emu.screen.buffer[0][c].data for c in range(11))
        row1 = "".join(emu.screen.buffer[1][c].data for c in range(5))
        self.assertEqual(row0, "hello world")
        self.assertEqual(row1, "line2")
        emu.feed(b"\x1b[?1049hALT")
        self.assertIs(emu.screen, emu.alternate)
        self.assertEqual("".join(emu.screen.buffer[0][c].data for c in range(3)), "ALT")
        emu.feed(b"\x1b[?1049l")
        self.assertIs(emu.screen, emu.main)
        emu.resize(30, 6)
        self.assertEqual((emu.screen.columns, emu.screen.lines), (30, 6))
        self.assertEqual(
            "".join(emu.screen.buffer[0][c].data for c in range(11)), "hello world"
        )

        with patch.object(tui_terminal, "TerminalEmulator", None):
            from oc_box import tui_backend, web_manager_terminal as wmt

            worker = wmt.ManagerTerminal(
                "a" * 32,
                "ses_fallback",
                approved=True,
                current=lambda: True,
                attach=lambda *a, **kw: tui_backend.TerminalHandle(
                    ["true"], {}, lambda: None, "ses_fallback", existing_only=True
                ),
            )
            with self.assertRaises(tv.TerminalViewError):
                tv.ManagerTerminalView(worker, columns=20, rows=4)
            view = tv.ManagerTerminalView(
                worker, columns=20, rows=4, allow_stdlib_fallback=True
            )
            self.assertIsInstance(view._emulator, tv._StdlibTerminalEmulator)
            view.close()
            worker.detach()

    def test_terminal_upgrade_accepts_brave_privacy_and_client_hint_headers(self):
        import base64
        from oc_box import web_manager_terminal_browser as tb

        host = f"manager.{'a' * 32}.localhost:41234".encode("ascii")
        origin = b"http://" + host
        proof_word = b".".join(
            base64.urlsafe_b64encode(value).rstrip(b"=")
            for value in (b"n" * 32, b"p" * 32)
        )
        head = b"\r\n".join(
            (
                b"GET " + tb.PATH + b" HTTP/1.1",
                b"Host: " + host,
                b"Origin: " + origin,
                b"Connection: Upgrade",
                b"Upgrade: websocket",
                b"Sec-WebSocket-Version: 13",
                b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                b"Sec-WebSocket-Protocol: "
                + tb.PROTOCOL
                + b", oc-box.proof."
                + proof_word,
                b"Sec-GPC: 1",
                b"DNT: 1",
                b"Priority: u=1, i",
                b'Sec-CH-UA: "Brave";v="137", "Chromium";v="137"',
                b"Sec-CH-UA-Mobile: ?0",
                b'Sec-CH-UA-Platform: "Linux"',
            )
        )
        upgrade = tb.parse_upgrade(head, authority=host, origin=origin)
        self.assertEqual(upgrade.origin, origin.decode("ascii"))
        with self.assertRaises(tb.TerminalBrowserError):
            tb.parse_upgrade(
                head + b"\r\nCookie: foo=bar", authority=host, origin=origin
            )

    def test_live_session_rail_groups_tui_tabs_history_and_archived(self):
        fake = object.__new__(attach.AttachedStudioOwner)
        fake._connection = {"workspace": "a" * 32}
        fake.owner = SimpleNamespace(
            box=SimpleNamespace(container_project=lambda d: "/proj/demo")
        )
        fake.data = {"id": "a" * 32, "container": "c1", "project": "/proj/demo"}
        fake._open_tui_tabs = lambda **_options: (
            ["ses_tab1", "ses_tab2", "ses_tab3"],
            "valid",
            "ses_tab1",
        )
        rows = [
            {
                "id": "ses_tab1",
                "title": "web studio",
                "time": {"created": 1, "updated": 3},
            },
            {
                "id": "ses_tab2",
                "title": "! history read ahead",
                "time": {"created": 1, "updated": 2},
            },
            {"id": "ses_hist", "title": "Older", "time": {"created": 1, "updated": 1}},
            {
                "id": "ses_arch",
                "title": "Archived one",
                "time": {"created": 1, "updated": 1, "archived": 99},
            },
        ]

        def fake_api(method, path, value=None):
            if path.startswith("/api/session?"):
                self.assertIn("parentID=null", path)
                return {"data": rows}
            if path == "/api/session/ses_tab3":
                return {
                    "data": {
                        "id": "ses_tab3",
                        "title": "Agents.md",
                        "time": {"created": 1, "updated": 4},
                    }
                }
            return {}

        fake.api_request = fake_api
        rail = fake.live_session_rail(active_session="ses_tab1")
        self.assertEqual(rail["workspace"], "demo")
        self.assertEqual(rail["tuiStatus"], "valid")
        self.assertEqual(
            [t["id"] for t in rail["tuiTabs"]], ["ses_tab1", "ses_tab2", "ses_tab3"]
        )
        self.assertEqual(rail["tuiTabs"][2]["title"], "Agents.md")
        self.assertEqual(
            [h["id"] for h in rail["history"]], ["ses_tab1", "ses_tab2", "ses_hist"]
        )
        self.assertEqual([a["id"] for a in rail["archived"]], ["ses_arch"])

    def test_live_memory_refusals_return_fixed_diagnostics_without_retry(self):
        owner = self._make_owner()
        item = {
            "workspace_id": self.data["id"],
            "container_id": self.cid,
            "started_at": self.started_at,
            "project": str(self.project),
            "state": "running",
            "project_status": "present",
            "effective_limits": {"cpu_cores": 4.0, "memory_bytes": 8 * tui_limits.GIB},
        }
        for reason in ("cgroup-controllers", "pending", "unverified"):
            with (
                self.subTest(reason=reason),
                patch.object(
                    owner,
                    "_collect_workspace_report",
                    return_value={"workspaces": [item]},
                ),
                patch.object(
                    tui_limit_apply, "apply", side_effect=tui_limits.LimitError(reason)
                ) as apply,
                patch.object(owner, "live_status_snapshot") as snapshot,
            ):
                response = owner.apply_live_limits({"memory_bytes": 6 * tui_limits.GIB})
            self.assertEqual(
                response, {"ok": False, "message": tui_limits.LIMIT_MESSAGES[reason]}
            )
            apply.assert_called_once()
            self.assertEqual(apply.call_args.args[1].memory, 6 * tui_limits.GIB)
            snapshot.assert_not_called()

    def test_live_status_and_settings_read_write_contracts(self):
        with tempfile.TemporaryDirectory(prefix="studio-live-settings-") as td:
            root = Path(td)
            state = root / "state"
            proj = root / "demo"
            state.mkdir(mode=0o700)
            proj.mkdir(mode=0o700)
            with patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(state)}):
                ws_path, ws_data = box.create_workspace(proj, "tumbleweed")
                ws_data["opencode_version"] = "2.5.1"
                box.atomic_json(ws_path, ws_data)
                fake = object.__new__(attach.AttachedStudioOwner)
                fake._host_sampler = None
                fake._status_lock = Lock()
                fake._cpu_sampler = status_report.ContainerCpuSampler(max_entries=4)
                fake._engine_env = {}
                fake._identity = SimpleNamespace(
                    container_id="b" * 64, started_at="2026-12-13T20:00:00Z"
                )
                fake._connection = {"workspace": ws_data["id"]}
                fake.data = ws_data
                fake.owner = SimpleNamespace(box=box, path=ws_path)

                def fake_podman(*args, **kwargs):
                    if args[:2] == ("container", "inspect"):
                        return SimpleNamespace(
                            returncode=0,
                            stdout=json.dumps(
                                [
                                    {
                                        "Id": "b" * 64,
                                        "Config": {
                                            "Labels": {
                                                "io.oc-box.workspace": ws_data["id"]
                                            }
                                        },
                                        "State": {
                                            "Status": "running",
                                            "Running": True,
                                            "StartedAt": "2026-12-13T20:00:00Z",
                                            "OOMKilled": False,
                                            "ExitCode": 0,
                                        },
                                        "RestartCount": 0,
                                        "HostConfig": {
                                            "NanoCpus": 4_000_000_000,
                                            "Memory": 8 * 1024**3,
                                            "PidsLimit": 4096,
                                        },
                                        "Mounts": [],
                                    }
                                ]
                            ),
                            stderr="",
                        )
                    if args[:1] == ("stats",):
                        return SimpleNamespace(
                            returncode=0,
                            stdout=json.dumps(
                                {
                                    "ContainerID": "b" * 64,
                                    "CPU": 42.5,
                                    "MemUsage": 2 * 1024**3,
                                    "MemLimit": 8 * 1024**3,
                                    "MemPerc": 25.0,
                                    "PIDs": 77,
                                    "BlockInput": 1234567,
                                    "BlockOutput": 7654321,
                                }
                            )
                            + "\n",
                            stderr="",
                        )
                    return SimpleNamespace(returncode=1, stdout="", stderr="")

                stats_rows = iter(
                    [
                        {
                            "ContainerID": "b" * 64,
                            "CPU": 42.5,
                            "CPUNano": 10_000_000_000,
                            "SystemNano": 1_000_000_000_000,
                            "MemUsage": 2 * 1024**3,
                            "MemLimit": 8 * 1024**3,
                            "MemPerc": 25.0,
                            "PIDs": 77,
                            "BlockInput": 1234567,
                            "BlockOutput": 7654321,
                        },
                        {
                            "ContainerID": "b" * 64,
                            "CPU": 42.7,
                            "CPUNano": 18_000_000_000,
                            "SystemNano": 1_002_000_000_000,
                            "MemUsage": 2 * 1024**3,
                            "MemLimit": 8 * 1024**3,
                            "MemPerc": 25.0,
                            "PIDs": 81,
                            "BlockInput": 1234567,
                            "BlockOutput": 7654321,
                        },
                    ]
                )

                with patch.object(box, "podman", side_effect=fake_podman) as podman:
                    snap = fake.live_status_snapshot(deadline=monotonic() + 2)
                self.assertTrue(
                    any(call.args[0] == "stats" for call in podman.call_args_list)
                )
                for call in podman.call_args_list:
                    self.assertGreater(call.kwargs["timeout"], 0)
                    self.assertLessEqual(call.kwargs["timeout"], 2)
                self.assertIn("host", snap)
                self.assertIn("workspace", snap)
                self.assertEqual(snap["workspace"]["name"], "demo")
                self.assertEqual(snap["workspace"]["metrics"]["cpu_percent"], 42.5)
                self.assertEqual(
                    snap["workspace"]["metrics"]["memory_bytes"], 2 * 1024**3
                )
                self.assertEqual(snap["workspace"]["metrics"]["pids"], 77)
                self.assertEqual(
                    snap["workspace"]["effective_limits"]["cpu_cores"], 4.0
                )
                self.assertEqual(
                    snap["workspace"]["effective_limits"]["memory_bytes"], 8 * 1024**3
                )
                self.assertEqual(snap["workspace"]["effective_limits"]["pids"], 4096)

                # Second poll uses stateful (CPUNano, SystemNano) interval delta (400.0%)
                # rather than Podman --no-stream lifetime average (42.7%).
                def fake_podman_delta(*args, **kwargs):
                    if args[:1] == ("stats",):
                        return SimpleNamespace(
                            returncode=0,
                            stdout=json.dumps(next(stats_rows)) + "\n",
                            stderr="",
                        )
                    return fake_podman(*args, **kwargs)

                fake._cpu_sampler = status_report.ContainerCpuSampler(max_entries=4)
                with patch.object(box, "podman", side_effect=fake_podman_delta):
                    snap_a = fake.live_status_snapshot()
                    snap_b = fake.live_status_snapshot()
                self.assertAlmostEqual(
                    snap_a["workspace"]["metrics"]["cpu_percent"], 42.5
                )
                self.assertAlmostEqual(
                    snap_b["workspace"]["metrics"]["cpu_percent"], 400.0
                )

                # Matching inspect metadata is not evidence of an applied limit.
                with (
                    fake._status_lock,
                    patch.object(box, "podman", side_effect=fake_podman) as podman,
                ):
                    limits = fake.apply_live_limits(
                        {"pids": 4096}, deadline=monotonic() + 2
                    )
                self.assertEqual(
                    limits, {"ok": False, "message": "No limit changes requested."}
                )
                self.assertFalse(
                    any(call.args[0] == "stats" for call in podman.call_args_list)
                )

                # A verified update should return its receipt even when the status sampler is busy.
                with (
                    fake._status_lock,
                    patch.object(box, "podman", side_effect=fake_podman),
                    patch.object(tui_limit_apply, "apply") as apply,
                ):
                    for requested in (4608, 3584):
                        with self.subTest(pids=requested):
                            apply.reset_mock()
                            deadline = monotonic() + 2
                            current = Mock()
                            limits = fake.apply_live_limits(
                                {"pids": requested}, deadline=deadline, check=current
                            )
                            self.assertTrue(limits["ok"], limits)
                            self.assertEqual(limits["limits"], {"pids": requested})
                            self.assertIsNone(limits["status"])
                            self.assertEqual(apply.call_args.args[1].target.pids, 4096)
                            self.assertEqual(apply.call_args.args[1].pids, requested)
                            self.assertEqual(
                                apply.call_args.kwargs["deadline"], deadline
                            )
                            self.assertIs(apply.call_args.kwargs["check"], current)
                    apply.side_effect = tui_limits.LimitError("unverified")
                    self.assertEqual(
                        fake.apply_live_limits({"cpu_cores": 4.5}),
                        {
                            "ok": False,
                            "message": tui_limits.LIMIT_MESSAGES["unverified"],
                        },
                    )

                settings = fake.live_settings_read()
                self.assertIn("preferences", settings)
                self.assertEqual(settings["preferences"]["host_drop"], True)
                self.assertEqual(settings["preferences"]["activity_timeline"], False)

                saved = fake.live_settings_write(
                    {
                        "section": "preferences",
                        "values": {
                            "host_drop": False,
                            "activity_timeline": True,
                            "inline_timestamps": True,
                            "startup_logo": "ascii",
                        },
                    }
                )
                self.assertTrue(saved["ok"], saved)
                self.assertFalse(saved["settings"]["preferences"]["host_drop"])
                self.assertTrue(saved["settings"]["preferences"]["activity_timeline"])
                self.assertTrue(saved["settings"]["preferences"]["inline_timestamps"])
                self.assertEqual(
                    saved["settings"]["preferences"]["startup_logo"], "ascii"
                )

                def fake_sb_api(method, path, value=None):
                    if path == "/api/session/active":
                        return {
                            "data": {
                                "ses_sb1": {"type": "running"},
                                "ses_sb_child": {"type": "running"},
                            }
                        }
                    if path == "/api/session/ses_sb1":
                        return {
                            "data": {
                                "id": "ses_sb1",
                                "title": "Sidebar test",
                                "cost": 0.1234,
                                "tokens": {
                                    "input": 1200,
                                    "output": 450,
                                    "reasoning": 100,
                                    "cache": {"read": 300, "write": 50},
                                },
                            }
                        }
                    if path == "/api/session/ses_sb1/diff":
                        return {
                            "data": [
                                {"file": "src/app.py", "additions": 14, "deletions": 2}
                            ]
                        }
                    if path == "/api/experimental/session/ses_sb1/context/usage":
                        return {
                            "data": {
                                "estimatedTotal": 42000,
                                "window": {"measured": 42000, "limit": 200000},
                            }
                        }
                    if path == "/api/experimental/job?sessionID=ses_sb1":
                        return {
                            "data": [
                                {
                                    "id": "job_1",
                                    "kind": "subagent",
                                    "sessionID": "ses_sb1",
                                    "childSessionID": "ses_sb_child",
                                    "title": "Explorer",
                                    "status": "running",
                                }
                            ]
                        }
                    if path == "/api/session/ses_sb1/context":
                        return {
                            "data": [
                                {
                                    "type": "assistant",
                                    "model": {
                                        "providerID": "copilot",
                                        "modelID": "gemini-4",
                                    },
                                    "content": [
                                        {
                                            "type": "tool",
                                            "name": "todowrite",
                                            "state": {
                                                "status": "completed",
                                                "input": {
                                                    "todos": [
                                                        {
                                                            "content": "Step one",
                                                            "status": "completed",
                                                        },
                                                        {
                                                            "content": "Step two",
                                                            "status": "in_progress",
                                                        },
                                                    ]
                                                },
                                            },
                                        }
                                    ],
                                }
                            ]
                        }
                    if path.startswith("/api/mcp"):
                        return {
                            "data": [
                                {"name": "exa", "status": {"status": "connected"}},
                                {
                                    "name": "duckduckgo",
                                    "status": {"status": "connected"},
                                },
                                {
                                    "name": "brave-search",
                                    "status": {"status": "connected"},
                                },
                                {
                                    "name": "disabled-one",
                                    "status": {"status": "disabled"},
                                },
                            ]
                        }
                    if path.startswith("/api/plugin"):
                        return {
                            "data": [
                                {"id": "oc-box.ui-state", "state": {"status": "active"}}
                            ]
                        }
                    return {}

                fake.api_request = fake_sb_api
                sb = fake.live_session_sidebar("ses_sb1")
                self.assertTrue(sb["running"])
                self.assertEqual(sb["model"], "copilot/gemini-4")
                self.assertEqual(sb["context"]["used"], 42000)
                self.assertEqual(sb["context"]["limit"], 200000)
                self.assertEqual(sb["context"]["percent"], 21.0)
                self.assertEqual(len(sb["todos"]), 2)
                self.assertEqual(sb["diff"][0]["file"], "src/app.py")
                self.assertEqual(sb["jobs"][0]["id"], "job_1")
                self.assertTrue(sb["jobs"][0]["running"])
                self.assertEqual(
                    [(m["name"], m["status"]) for m in sb["mcp"][:3]],
                    [
                        ("brave-search", "connected"),
                        ("duckduckgo", "connected"),
                        ("exa", "connected"),
                    ],
                )
                self.assertEqual(sb["plugins"][0]["id"], "oc-box.ui-state")
                self.assertTrue(len(sb["features"]) >= 5)

                # Live attachment send validates MIME, base64, and posts inline files
                import base64

                posted = []

                def fake_send_api(method, path, body=None):
                    if method == "GET" and path == "/api/session/ses_sb1":
                        return {
                            "data": {
                                "id": "ses_sb1",
                                "time": {"created": 1, "updated": 2},
                            }
                        }
                    if method == "POST" and path == "/api/session/ses_sb1/prompt":
                        posted.append(body)
                        return {
                            "data": {
                                "id": "msg_att1",
                                "sessionID": "ses_sb1",
                                "type": "user",
                                "delivery": "queue",
                            }
                        }
                    return {}

                fake.api_request = fake_send_api
                png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n1234").decode("ascii")
                ok = fake.live_send_with_files(
                    "ses_sb1",
                    {
                        "text": "check image",
                        "files": [
                            {
                                "name": "../shot.png",
                                "mime": "image/png",
                                "data": png_b64,
                            }
                        ],
                    },
                )
                self.assertEqual(ok["status"], "queued")
                self.assertEqual(len(posted), 1)
                self.assertEqual(posted[0]["files"][0]["name"], "shot.png")
                self.assertTrue(
                    posted[0]["files"][0]["uri"].startswith("data:image/png;base64,")
                )
                bad_mime = fake.live_send_with_files(
                    "ses_sb1",
                    {
                        "text": "bad",
                        "files": [
                            {
                                "name": "a.bin",
                                "mime": "application/octet-stream",
                                "data": png_b64,
                            }
                        ],
                    },
                )
                self.assertEqual(bad_mime["status"], "refused")

    def test_api_post_stdin_delivers_large_payload_without_argv_e2big_or_leaks(self):
        import base64
        import http.server
        import socket
        import sys
        import threading

        from oc_box import workspace_service as ws

        received = []

        class EchoPrompt(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                body = json.loads(raw.decode("utf-8"))
                received.append((self.path, self.headers.get("Authorization"), body))
                reply = json.dumps(
                    {
                        "data": {
                            "id": "msg_large1",
                            "sessionID": "ses_large1",
                            "type": "user",
                            "delivery": "queue",
                            "payload": body,
                        }
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

        srv = http.server.HTTPServer(("127.0.0.1", 0), EchoPrompt)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            seen_argv = []

            def local_exec(_data, args):
                seen_argv.append(list(args))
                return box.ContainerCommand(
                    [sys.executable, *args[1:]], {"PATH": "/usr/bin:/bin"}
                )

            # 220 KiB raw -> ~293 KiB base64 JSON (>2x Linux 128 KiB MAX_ARG_STRLEN)
            big_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"Z" * 225_000).decode(
                "ascii"
            )
            payload = {
                "text": "large screenshot test",
                "files": [
                    {
                        "uri": "data:image/png;base64," + big_b64,
                        "name": "image.png",
                        "source": {"type": "inline"},
                    }
                ],
                "delivery": "queue",
                "resume": True,
            }
            conn = {"url": f"http://127.0.0.1:{port}", "password": "secret-pw-value"}
            with patch.object(box, "exec_command", side_effect=local_exec):
                res = ws.api_post_stdin(
                    box,
                    {"id": "a" * 32, "container": "c"},
                    conn,
                    "/api/session/ses_large1/prompt",
                    payload,
                )
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["dispatched"], res)
            self.assertEqual(res["data"]["id"], "msg_large1")
            self.assertEqual(res["data"]["sessionID"], "ses_large1")
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0][0], "/api/session/ses_large1/prompt")
            self.assertEqual(
                len(received[0][2]["files"][0]["uri"]),
                len("data:image/png;base64,") + len(big_b64),
            )
            flat_argv = " ".join(seen_argv[0])
            self.assertNotIn("secret-pw-value", flat_argv)
            self.assertNotIn("large screenshot test", flat_argv)
            self.assertNotIn(big_b64[:64], flat_argv)

            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                dead_port = s.getsockname()[1]
            with patch.object(box, "exec_command", side_effect=local_exec):
                dead = ws.api_post_stdin(
                    box,
                    {"id": "a" * 32, "container": "c"},
                    {
                        "url": f"http://127.0.0.1:{dead_port}",
                        "password": "secret-pw-value",
                    },
                    "/api/session/ses_large1/prompt",
                    payload,
                )
            self.assertFalse(dead["ok"])
            self.assertFalse(dead["dispatched"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_live_sidebar_ignores_stale_subagent_and_live_reads_survive_expired_nonce(
        self,
    ):
        from time import monotonic
        from oc_box import web_manager_document_reads as doc_reads

        # 1. Stale/cancelled subagent row in /api/experimental/job must not show as running
        fake = object.__new__(attach.AttachedStudioOwner)
        fake.data = {"id": "a" * 32, "distro": "tumbleweed", "project": "/tmp"}
        fake.owner = type("O", (), {"path": Path("/tmp"), "box": box})()

        def fake_api(method, path, body=None):
            if path == "/api/session/active":
                return {"data": {}}
            if path.startswith("/api/experimental/job"):
                return {
                    "data": [
                        {
                            "id": "job_old_sub",
                            "kind": "subagent",
                            "sessionID": "ses_s1",
                            "childSessionID": "ses_dead_child",
                            "title": "Old cancelled review",
                            "status": "running",
                        },
                        {
                            "id": "job_foreign",
                            "kind": "shell",
                            "sessionID": "ses_other",
                            "title": "Other tab job",
                            "status": "running",
                        },
                    ]
                }
            return {"data": []}

        fake.api_request = fake_api
        sb = fake.live_session_sidebar("ses_s1")
        self.assertEqual(len(sb["jobs"]), 1)
        self.assertFalse(sb["jobs"][0]["running"])
        self.assertEqual(sb["jobs"][0]["status"], "settled")

        # 2. Live attached DocumentReads clears an expired pending nonce instead of closing grant
        reads_obj = object.__new__(doc_reads._DocumentReads)
        reads_obj._owner = fake
        reads_obj._coordinator = type("C", (), {"_live": lambda self: True})()
        reads_obj._grant = doc_reads.ReadGrant(None, frozenset(), monotonic() + 3600)
        reads_obj._pending = doc_reads._PendingRead(
            b"x" * 32, None, monotonic() - 10, None
        )
        reads_obj._closed = type("E", (), {"set": lambda self: None})()
        closed_called = []
        reads_obj._close_locked = lambda: closed_called.append(True)
        self.assertTrue(reads_obj._live())
        self.assertIsNone(reads_obj._pending)
        self.assertEqual(closed_called, [])


if __name__ == "__main__":
    unittest.main()
