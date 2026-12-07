"""Offline tests of the installed fixture's case-to-observation binding."""

from contextlib import contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import foreground_case as case
from tools.studio_installed_fixture import prepared_terminal_identity


_WORKSPACE = "a" * 32
_IMAGE = "b" * 64
_ARTIFACTS = case.send.ReviewedArtifacts(
    ("/usr/bin/podman", "c" * 64),
    ("/usr/bin/conmon", "d" * 64),
    ("/usr/bin/crun", "e" * 64),
)


class ConsoleObservationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.project, self.home = root / "project", root / "home"
        self.project.mkdir()
        (self.home / ".config/opencode").mkdir(parents=True)
        self.path = root / "state/workspaces" / _WORKSPACE / "workspace.json"
        self.handoff = SimpleNamespace(
            args=SimpleNamespace(
                podman=Path(_ARTIFACTS.podman[0]),
                oc_box=root / "installation/bin/oc-box",
            ),
            receipt={"podman_executable_sha256": _ARTIFACTS.podman[1]},
        )
        self.controls = SimpleNamespace(role="primary", scope=object())
        self.data = {
            "id": _WORKSPACE,
            "project": str(self.project),
            "ready": True,
            "opencode_version": "2.4.1",
        }
        self.sources = case.send.ProviderSources(b"legacy", b"wire", b"child")
        self.result = Mock()
        self.enterContext(patch.object(case, "_sources", return_value=self.sources))
        self.enterContext(
            patch.object(
                case.box, "find_workspace", return_value=(self.path, self.data)
            )
        )
        self.enterContext(
            patch.object(case.box, "state_root", return_value=root / "state")
        )

    def stage(self, browser="brave", *, terminal_identity=False):
        self.controls.deadline = monotonic() + 5
        staged = self.enterContext(
            case.profile.stage_profile(
                self.project,
                self.home,
                workspace_id=_WORKSPACE,
                image_id=_IMAGE,
                deadline=self.controls.deadline,
            )
        )
        plan, binding = case.claim_stage(
            self.handoff,
            staged,
            browser=browser,
            artifacts=_ARTIFACTS,
            terminal_identity=terminal_identity,
        )
        case.verify_stage(staged, binding, deadline=self.controls.deadline)
        with self.assertRaises(case.send.ForegroundSendRefused):
            case.claim_stage(
                self.handoff, staged, browser=browser, artifacts=_ARTIFACTS
            )
        return plan

    def arm(self, plan):
        return case.observe_console(
            self.handoff,
            self.controls,
            plan,
            workspace=_WORKSPACE,
            root=case.ROOT,
            result=self.result,
        )

    def test_exact_exit_finalizes_only_after_owner_observation_closes(self):
        plan = self.stage()
        run = case.profile._ForegroundLaunch(None, None, ())
        observation = SimpleNamespace(_launch=run, open=False)
        observed_profile = Mock(return_value=object())

        @contextmanager
        def watch(launcher, path, root, *, deadline, service):
            self.assertEqual(
                (launcher, path, root), (self.handoff.args.oc_box, self.path, case.ROOT)
            )
            self.assertEqual(deadline, self.controls.deadline)
            self.assertIs(service, owner.service)
            observation.open = True
            try:
                yield observation
            finally:
                observation.open = False

        def finalize(candidate):
            self.assertIs(candidate, observation)
            self.assertFalse(candidate.open)
            return evidence

        evidence = object()
        owner = Mock()
        owner.finalize.side_effect = finalize
        with (
            patch.object(
                case.send,
                "ForegroundSendService",
                return_value=nullcontext(owner),
            ) as start,
            patch.object(case.send.installed, "_observe_installed_workspace", watch),
            patch.object(
                case.profile._StagedProfile,
                "observe_profile",
                return_value=observed_profile,
            ) as bind,
            self.assertRaises(SystemExit) as raised,
            self.arm(plan),
        ):
            callback = start.call_args.kwargs["observe_profile"]
            identity = object()
            for _ in range(2):
                self.assertIs(
                    callback(identity, self.controls.deadline),
                    observed_profile.return_value,
                )
            signal = SystemExit(0)
            raise signal
        self.assertIs(raised.exception, signal)
        bind.assert_called_once_with(run)
        owner.finalize.assert_called_once_with(observation)
        self.result.publish.assert_called_once_with(browser="brave", evidence=evidence)
        self.assertEqual(start.call_args.kwargs["artifacts"], _ARTIFACTS)
        self.assertIs(start.call_args.kwargs["sources"], self.sources)

    def test_opted_in_primary_only_publishes_after_send_service_completes(self):
        plan = self.stage(terminal_identity=True)
        self.assertTrue(plan.startswith(prepared_terminal_identity.CASE_PREFIX))
        run = object()
        owner = Mock()
        owner.service.side_effect = [False, True]

        @contextmanager
        def watch(*_, service, deadline):
            self.assertIsNot(service, owner.service)
            self.assertIs(service(run, deadline=deadline), False)
            publish.assert_not_called()
            self.assertIs(service(run, deadline=deadline), True)
            publish.assert_called_once_with(self.result, owner, run, deadline=deadline)
            yield object()

        with (
            patch.object(
                case.send, "ForegroundSendService", return_value=nullcontext(owner)
            ),
            patch.object(case.send.installed, "_observe_installed_workspace", watch),
            patch.object(prepared_terminal_identity, "publish") as publish,
            self.assertRaises(SystemExit),
            self.arm(plan),
        ):
            # The live frame is distinct from the ordinary result at exit.
            self.result.publish.assert_not_called()
            raise SystemExit(130)
        self.result.publish.assert_not_called()

    def test_nonzero_console_exit_is_preserved_and_false_successes_are_refused(self):
        plan = self.stage()
        owner = Mock()

        @contextmanager
        def watch(*_, **__):
            yield object()

        with (
            patch.object(
                case.send,
                "ForegroundSendService",
                return_value=nullcontext(owner),
            ),
            patch.object(case.send.installed, "_observe_installed_workspace", watch),
        ):
            # A fresh observation per simulated process exit.
            for value in (None, False, 256, -256):
                with (
                    self.subTest(value=value),
                    self.assertRaises(case.send.ForegroundSendRefused),
                    self.arm(plan),
                ):
                    raise SystemExit(value)
            with self.assertRaises(SystemExit) as raised, self.arm(plan):
                raise SystemExit(130)
        self.assertEqual(raised.exception.code, 130)
        owner.finalize.assert_not_called()
        self.result.publish.assert_not_called()

    def test_refused_finalization_publishes_no_result(self):
        plan = self.stage(browser="firefox")
        owner = Mock()
        owner.finalize.side_effect = case.send.ForegroundSendRefused(
            "synthetic-refusal"
        )
        with (
            patch.object(
                case.send, "ForegroundSendService", return_value=nullcontext(owner)
            ),
            patch.object(
                case.send.installed,
                "_observe_installed_workspace",
                return_value=nullcontext(object()),
            ),
            self.assertRaises(case.send.ForegroundSendRefused),
            self.arm(plan),
        ):
            raise SystemExit(0)
        self.result.publish.assert_not_called()

    def test_firefox_repeat_and_changed_registry_refuse_before_observation(self):
        plan = self.stage(browser="firefox")
        with patch.object(case.send, "ForegroundSendService") as start:
            self.controls.role = "repeat"
            with self.assertRaises(case.send.ForegroundSendRefused), self.arm(plan):
                self.fail("Firefox accepted a repeat")
            self.controls.role = "primary"
            self.data["project"] += "-replacement"
            with self.assertRaises(case.send.ForegroundSendRefused), self.arm(plan):
                self.fail("bound a replacement registration")
        start.assert_not_called()
