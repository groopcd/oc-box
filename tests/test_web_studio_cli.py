"""Focused `oc-box web` default Studio CLI checks without Podman or browser activity."""

import contextlib
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import (
    oc_box as box,
    web_studio_attach,
    workspace_service as service,
)


class DefaultWebStudioCliTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(
            patch.dict(
                os.environ,
                {"OC_BOX_STATE_HOME": str(root / "state"), "OC_BOX_CONTAINER": ""},
            )
        )
        self.project = root / "project"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data.update(ready=True, opencode_version="2.5.1")
        box.atomic_json(self.path, self.data)

    def test_retired_flags_rejected_and_default_web_flags_accepted(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for retired in (
                ["--studio"],
                ["--studio", "--session", "ses_fixture"],
                ["--attachments"],
                ["--workspace-layout"],
                ["--read-only", "--send-only"],
            ):
                with self.subTest(args=retired), self.assertRaises(SystemExit) as err:
                    service.parse_web_args(retired)
                self.assertEqual(err.exception.code, 2)

        parsed = service.parse_web_args([])
        self.assertIsNone(parsed.session)
        self.assertFalse(parsed.read_only)
        self.assertFalse(parsed.send_only)
        self.assertFalse(parsed.no_open)
        self.assertEqual(parsed.port, 0)
        self.assertFalse(parsed.no_vault)

        ro = service.parse_web_args(
            [
                "--read-only",
                "--project",
                str(self.project),
                "--no-open",
                "--port",
                "9090",
            ]
        )
        self.assertTrue(ro.read_only)
        self.assertFalse(ro.send_only)
        self.assertTrue(ro.no_open)
        self.assertEqual(ro.port, 9090)
        self.assertEqual(ro.project, self.project)

        so = service.parse_web_args(["--send-only", "--session", "ses_fixture"])
        self.assertTrue(so.send_only)
        self.assertFalse(so.read_only)
        self.assertEqual(so.session, "ses_fixture")

    def test_running_workspace_attaches_directly_without_lock_or_vault(self):
        cases = (
            ([], None, False, False),
            (["--session", "ses_explicit"], "ses_explicit", False, False),
            (["--read-only"], "ses_running_root", True, False),
            (["--send-only"], "ses_running_root", False, True),
        )
        fake_attached = service.AttachedControl(
            {
                "url": "http://127.0.0.1:41234",
                "password": "a" * 32,
                "workspace": self.data["id"],
                "version": "2.5.1",
                "session": "ses_running_root",
            },
            Mock(),
            os.getpid(),
        )
        with (
            patch.object(Path, "cwd", return_value=self.project),
            patch.object(box, "check_backend"),
            patch.object(service, "preflight_port"),
            patch.object(service, "controller_running", return_value=True),
            patch.object(
                service,
                "_attach_control",
                return_value=contextlib.nullcontext(fake_attached),
            ) as attach_ctl,
            patch.object(
                web_studio_attach, "run_live_studio", return_value=0
            ) as run_live,
            patch.object(box, "workspace_lock", side_effect=AssertionError("lock")),
            patch.object(
                box, "detect_opencode_release", side_effect=AssertionError("probe")
            ),
            patch.object(
                box, "launch_credentials", side_effect=AssertionError("vault")
            ),
        ):
            for flags, _, _, _ in cases:
                with self.subTest(flags=flags):
                    self.assertEqual(box.main(["web", "--no-open", *flags]), 0)
        self.assertEqual(attach_ctl.call_count, len(cases))
        for (_, session, read_only, send_only), call in zip(
            cases, run_live.call_args_list, strict=True
        ):
            kwargs = call.kwargs
            self.assertFalse(kwargs["owning"])
            self.assertIs(kwargs["control_socket"], fake_attached.stream)
            self.assertTrue(kwargs["no_open"])
            self.assertEqual(kwargs["requested_session"], session)
            self.assertEqual(kwargs["read_only"], read_only)
            self.assertEqual(kwargs["send_only"], send_only)

    def test_attach_rejects_owner_only_flags(self):
        for flag in ("--no-vault", "--live-history-sync", "--no-live-history-sync"):
            with (
                self.subTest(flag=flag),
                patch.object(Path, "cwd", return_value=self.project),
                patch.object(box, "check_backend"),
                patch.object(service, "preflight_port"),
                patch.object(service, "controller_running", return_value=True),
                patch.object(box, "workspace_lock", side_effect=AssertionError("lock")),
                self.assertRaisesRegex(box.BoxError, "attached web client"),
            ):
                box.main(["web", flag])

    def test_ssh_with_a_port_checks_the_next_one_before_anything_changes(self):
        checked = []

        def preflight(port):
            checked.append(port)
            if port == 18081:
                raise OSError("in use")

        with patch.dict(os.environ), patch.object(
            Path, "cwd", return_value=self.project
        ), patch.object(box, "check_backend"), patch.object(
            service, "preflight_port", preflight
        ), patch.object(
            box, "workspace_lock", side_effect=AssertionError("lock")
        ), self.assertRaisesRegex(box.BoxError, "18081"):
            os.environ.pop("OC_BOX_SSH_PORT_HINTS", None)
            os.environ.pop("OC_BOX_CONTAINER", None)
            box.main(["web", "--ssh", "--port", "18080"])
        self.assertEqual(checked, [18080, 18081])

    def test_a_port_in_use_is_said_in_words_before_anything_changes(self):
        for error, words in (
            (OSError(98, "Address already in use"), "18080 on 127.0.0.1 is in use"),
            (PermissionError(13, "denied"), "18080 is privileged"),
        ):
            with self.subTest(words), patch.dict(os.environ), patch.object(
                Path, "cwd", return_value=self.project
            ), patch.object(box, "check_backend"), patch.object(
                service, "preflight_port", side_effect=error
            ), patch.object(
                box, "workspace_lock", side_effect=AssertionError("lock")
            ), self.assertRaisesRegex(box.BoxError, words):
                os.environ.pop("OC_BOX_CONTAINER", None)
                box.main(["web", "--port", "18080"])

    def test_web_refuses_inside_container_and_validates_port_and_session(self):
        with patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}):
            with self.assertRaises(box.BoxError):
                box.main(["web"])
        with self.assertRaises(box.BoxError):
            box.main(["web", "--port", "70000"])
        with self.assertRaises(box.BoxError):
            box.main(["web", "--session", "bad/session"])

    def test_validate_web_release_requires_stable_v2(self):
        args = SimpleNamespace()
        with self.assertRaises(box.BoxError):
            box._validate_web_release(args, "1.19.5")
        box._validate_web_release(args, "2.4.1")
        box._validate_web_release(args, "2.5.1")


if __name__ == "__main__":
    unittest.main()
