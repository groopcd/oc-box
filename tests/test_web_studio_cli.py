"""Focused launcher checks without Podman, native services or browser activity."""

import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from oc_box import (
    activity_log,
    oc_box as box,
    studio_init_offer,
    vault,
    web_studio_guest_owner,
    web_studio_installed as studio,
    workspace_control,
    workspace_service as service,
)


class StudioCliTests(unittest.TestCase):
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
        self.data.update(ready=True, opencode_version="2.4.1")
        box.atomic_json(self.path, self.data)
        self.host = stack.enter_context(
            patch.object(web_studio_guest_owner, "_regular_host", return_value=True)
        )
        self.foreground = Mock()
        self.terminal = stack.enter_context(
            patch.object(
                studio_init_offer,
                "terminal",
                side_effect=lambda: contextlib.nullcontext(self.foreground),
            )
        )
        self.run = stack.enter_context(
            patch.object(studio, "run_workspace", wraps=studio.run_workspace)
        )
        for module, name in (
            (service, "preflight_port"),
            (service, "controller_running"),
            (service, "attach"),
            (service, "web_session"),
            (box, "_main_command"),
            (box, "check_backend"),
            (box, "workspace_lock"),
            (box, "create_workspace"),
            (box, "detect_opencode_release"),
            (box, "run"),
            (activity_log, "record_event"),
            (vault, "hidden"),
            (workspace_control, "capture_reviewed"),
            (studio.local, "pin_local_witness_engine"),
            (studio.browser, "launch_resident"),
        ):
            effect = stack.enter_context(
                patch.object(module, name, side_effect=AssertionError(name))
            )
            self.addCleanup(effect.assert_not_called)

    def cli(self, *args, studio_session=True):
        stderr, stdout = io.StringIO(), io.StringIO()
        argv = ["oc-box", "web", "--studio"]
        if studio_session:
            argv += ["--session", "ses_fixture"]
        with (
            patch.object(box.sys, "argv", [*argv, *args]),
            contextlib.redirect_stderr(stderr),
            contextlib.redirect_stdout(stdout),
        ):
            result = box.entrypoint()
        self.assertEqual(stdout.getvalue(), "")
        return result, stderr.getvalue()

    def assert_refused(self, step, *args):
        self.assertEqual(self.cli(*args), (1, f"oc-box: {step.value}\n"))

    def snapshot(self):
        state = self.path.parent.parent.parent
        return {
            entry.relative_to(state): None if entry.is_dir() else entry.read_bytes()
            for entry in state.rglob("*")
        }

    def test_exact_selectors_pass_original_stop_review_to_the_real_fence(self):
        for selector, existing_stop in (
            (("--project", str(self.project)), False),
            (("--workspace", self.data["id"]), True),
        ):
            with self.subTest(selector=selector[0]):
                baseline = (
                    workspace_control.request_stop(self.path) if existing_stop else None
                )
                before = self.snapshot()
                self.assert_refused(studio.Step.SEND_REVIEW_UNVERIFIED, *selector)
                self.run.assert_called_once_with(
                    box,
                    self.path,
                    self.data,
                    "ses_fixture",
                    reviewed_stop=baseline,
                    read_only=False,
                    send_only=False,
                )
                self.assertEqual(self.snapshot(), before)
                self.run.reset_mock()

    def test_absence_from_current_project_does_not_initialize_stop_control(self):
        before = self.snapshot()
        with patch.object(Path, "cwd", return_value=self.project):
            self.assert_refused(studio.Step.SEND_REVIEW_UNVERIFIED)
        self.run.assert_called_once_with(
            box,
            self.path,
            self.data,
            "ses_fixture",
            reviewed_stop=None,
            read_only=False,
            send_only=False,
        )
        self.assertEqual(self.snapshot(), before)

    def test_explicit_modes_reuse_the_original_scope_and_stop_review(self):
        baseline = workspace_control.request_stop(self.path)
        before = self.snapshot()
        self.run.return_value = studio.Result(studio.Step.INIT_UNVERIFIED)
        for option in ("--read-only", "--send-only"):
            with self.subTest(option=option):
                self.assert_refused(
                    studio.Step.INIT_UNVERIFIED, option, "--workspace", self.data["id"]
                )
                self.run.assert_called_once_with(
                    box,
                    self.path,
                    self.data,
                    "ses_fixture",
                    reviewed_stop=baseline,
                    read_only=option == "--read-only",
                    send_only=option == "--send-only",
                )
                self.assertEqual(self.snapshot(), before)
                self.run.reset_mock()

    def test_scope_and_stop_refusals_do_not_reach_installed_owner(self):
        unregistered = self.project / "unregistered"
        unregistered.mkdir()
        self.assert_refused(
            studio.Step.SCOPE_UNVERIFIED, "--project", str(unregistered)
        )
        marker = self.project / box.MARKER
        marker.write_text("b" * 32 + "\n")
        self.assert_refused(
            studio.Step.SCOPE_UNVERIFIED, "--workspace", self.data["id"]
        )
        marker.write_text(self.data["id"] + "\n")
        self.assert_refused(studio.Step.SCOPE_UNVERIFIED, "--workspace", "")
        workspace_control.request_stop(self.path)
        workspace_control.mark_uncertain(self.path)
        self.assert_refused(
            studio.Step.SCOPE_UNVERIFIED, "--project", str(self.project)
        )
        # A partial control directory must not be interpreted as absent.
        self.path.with_name("control").joinpath("history-stop.json").unlink()
        self.assert_refused(
            studio.Step.SCOPE_UNVERIFIED, "--workspace", self.data["id"]
        )
        self.run.assert_not_called()

    def test_registration_changed_during_stop_review_is_not_adopted(self):
        observe = workspace_control.observe

        def changed(path):
            token = observe(path)
            box.atomic_json(path, {**self.data, "ready": False})
            return token

        with patch.object(workspace_control, "observe", side_effect=changed):
            self.assert_refused(
                studio.Step.SCOPE_UNVERIFIED, "--workspace", self.data["id"]
            )
        self.run.assert_not_called()

    def test_host_foreground_is_required_before_selection_and_again_after_review(self):
        with patch.object(box, "find_workspace") as select:
            self.host.return_value = False
            self.assert_refused(studio.Step.FOREGROUND_REQUIRED)
            self.terminal.assert_not_called()
            self.host.return_value = True
            self.terminal.return_value = contextlib.nullcontext(None)
            self.terminal.side_effect = None
            self.assert_refused(studio.Step.FOREGROUND_REQUIRED)
            select.assert_not_called()
        self.terminal.return_value = contextlib.nullcontext(self.foreground)
        self.foreground.check.side_effect = OSError("private diagnostic")
        self.assert_refused(
            studio.Step.FOREGROUND_REQUIRED, "--project", str(self.project)
        )
        self.run.assert_not_called()

    def test_mode_is_exact_and_rejects_ordinary_options_before_review(self):
        for flags in (
            (),
            ("--port=0",),
            ("--no-open",),
            ("--no-vault",),
            ("--attachments",),
            ("--workspace-layout",),
            ("--no-journald",),
            ("--verbose",),
            ("--s", "ses_other"),
            ("--read-only", "--send-only"),
        ):
            with self.subTest(flags=flags), self.assertRaises(SystemExit) as error:
                self.cli(*flags, studio_session=bool(flags))
            self.assertEqual(error.exception.code, 2)
        with contextlib.redirect_stderr(io.StringIO()):
            for flag in ("--studi", "--studio=true", "--read-only", "--send-only"):
                with self.subTest(flag=flag), self.assertRaises(SystemExit) as error:
                    service.parse_web_args([flag, "--session=ses_fixture"])
                self.assertEqual(error.exception.code, 2)
        ordinary = service.parse_web_args(["--s", "ses_fixture", "--workspace-layout"])
        self.assertFalse(ordinary.studio)
        self.assertTrue(ordinary.workspace_layout)
        self.assertEqual(ordinary.session, "ses_fixture")
        self.assertEqual(
            self.cli("--session", "ses_" + "a" * 125, studio_session=False),
            (1, "oc-box: --session must be a valid native root session ID.\n"),
        )
        self.terminal.assert_not_called()
        self.run.assert_not_called()
