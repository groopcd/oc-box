"""Offline tests of the installed fixture's case-to-observation binding."""

from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import foreground_case as case
from tools.studio_installed_fixture import foreground_controls as controls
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
        self._stack = ExitStack()
        self.addCleanup(self._stack.close)
        root = Path(self._stack.enter_context(TemporaryDirectory()))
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
        self._stack.enter_context(
            patch.object(case, "_sources", return_value=self.sources)
        )
        self._stack.enter_context(
            patch.object(
                case.box, "find_workspace", return_value=(self.path, self.data)
            )
        )
        self._stack.enter_context(
            patch.object(case.box, "state_root", return_value=root / "state")
        )

    def stage(
        self,
        browser="brave",
        *,
        terminal_identity=False,
        deferred_merge=False,
        stack=None,
    ):
        self.controls.deadline = monotonic() + 5
        cm = case.profile.stage_profile(
            self.project,
            self.home,
            workspace_id=_WORKSPACE,
            image_id=_IMAGE,
            deadline=self.controls.deadline,
        )
        staged = (
            self._stack.enter_context(cm) if stack is None else stack.enter_context(cm)
        )
        plan, binding = case.claim_stage(
            self.handoff,
            staged,
            browser=browser,
            artifacts=_ARTIFACTS,
            terminal_identity=terminal_identity,
            deferred_merge=deferred_merge,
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

    def test_opted_in_primary_passes_the_result_without_wrapping_the_callback(self):
        plan = self.stage(terminal_identity=True)
        self.assertTrue(plan.startswith(prepared_terminal_identity.CASE_PREFIX))
        owner = Mock()

        @contextmanager
        def watch(*_, service, deadline):
            self.assertIs(service, owner.service)
            yield object()

        with (
            patch.object(
                case.send, "ForegroundSendService", return_value=nullcontext(owner)
            ) as start,
            patch.object(case.send.installed, "_observe_installed_workspace", watch),
            self.assertRaises(SystemExit),
            self.arm(plan),
        ):
            self.assertIs(start.call_args.kwargs["terminal_result"], self.result)
            self.assertNotIn("observe_deferred", start.call_args.kwargs)
            self.result.publish.assert_not_called()
            raise SystemExit(130)
        self.result.publish.assert_not_called()

    def test_deferred_merge_primary_enrolls_mirror_observes_and_publishes_receipt(self):
        for terminal in (False, True):
            with self.subTest(terminal=terminal), ExitStack() as sub:
                self.result.reset_mock()
                fresh = Path(sub.enter_context(TemporaryDirectory()))
                self.home = fresh / "home"
                (self.home / ".config/opencode").mkdir(parents=True)
                plan = self.stage(
                    terminal_identity=terminal, deferred_merge=True, stack=sub
                )
                self.assertEqual(
                    plan.startswith(prepared_terminal_identity.CASE_PREFIX), terminal
                )
                expected_prefix = (
                    controls._TERMINAL_CASE_PREFIX if terminal else b""
                ) + controls._DEFERRED_CASE_PREFIX
                self.assertTrue(plan.startswith(expected_prefix))
                events = []
                mirror = object()
                prior = object()
                receipt = object()
                evidence = object()
                run, witness = object(), object()
                observation = SimpleNamespace(_launch=run)

                @contextmanager
                def watch_mirror(handoff, path, *, deadline):
                    self.assertIs(handoff, self.handoff)
                    self.assertEqual(path, self.path)
                    self.assertEqual(deadline, self.controls.deadline)
                    events.append("mirror-enter")
                    try:
                        yield mirror
                    finally:
                        events.append("mirror-exit")

                @contextmanager
                def watch_workspace(*_, service, deadline):
                    events.append("workspace-enter")
                    self.assertIs(service, owner.service)
                    try:
                        yield observation
                    finally:
                        events.append("workspace-exit")

                owner = Mock()
                owner.finalize.return_value = evidence
                self.result.receive_retired_grant.return_value = prior
                deferred_instance = Mock()
                deferred_instance.join.return_value = receipt

                from tools.studio_installed_fixture import (
                    deferred_merge_inputs as merge_inputs,
                    deferred_merge_store as merge_store,
                )

                with (
                    patch.object(
                        merge_store, "watch_synthetic_mirror", side_effect=watch_mirror
                    ),
                    patch.object(
                        merge_inputs,
                        "DeferredMergeInputs",
                        return_value=deferred_instance,
                    ) as build_deferred,
                    patch.object(
                        case.send,
                        "ForegroundSendService",
                        return_value=nullcontext(owner),
                    ) as start,
                    patch.object(
                        case.send.installed,
                        "_observe_installed_workspace",
                        watch_workspace,
                    ),
                    self.assertRaises(SystemExit) as raised,
                    self.arm(plan),
                ):
                    self.assertEqual(
                        start.call_args.kwargs["terminal_result"],
                        self.result if terminal else None,
                    )
                    callback = start.call_args.kwargs["observe_deferred"]
                    callback(witness, run, deadline=self.controls.deadline)
                    with self.assertRaises(case.send.ForegroundSendRefused):
                        callback(witness, run, deadline=self.controls.deadline)
                    raise SystemExit(0)
                self.assertEqual(raised.exception.code, 0)
                self.assertEqual(
                    events,
                    [
                        "mirror-enter",
                        "workspace-enter",
                        "workspace-exit",
                        "mirror-exit",
                    ],
                )
                self.result.receive_retired_grant.assert_called_once_with(run)
                build_deferred.assert_called_once()
                self.assertIs(build_deferred.call_args.args[1], witness)
                self.assertIs(build_deferred.call_args.args[2], mirror)
                deferred_instance.observe.assert_called_once_with(prior)
                deferred_instance.join.assert_called_once_with(observation)
                self.result.publish.assert_called_once_with(
                    browser="brave", evidence=evidence, deferred=receipt
                )

    def test_deferred_primary_refuses_exit_zero_if_live_observer_never_ran(self):
        plan = self.stage(deferred_merge=True)
        owner = Mock()
        owner.finalize.return_value = object()
        from tools.studio_installed_fixture import deferred_merge_store as merge_store

        with (
            patch.object(
                merge_store,
                "watch_synthetic_mirror",
                return_value=nullcontext(object()),
            ),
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

    def test_repeat_ignores_primary_only_prefixes_and_invalid_prefixes_refuse(self):
        plan = self.stage(browser="brave", terminal_identity=True, deferred_merge=True)
        owner = Mock()
        owner.finalize.return_value = evidence = object()
        owner.repeat_proof = repeat = object()
        self.controls.role = "repeat"
        from tools.studio_installed_fixture import deferred_merge_store as merge_store

        with (
            patch.object(merge_store, "watch_synthetic_mirror") as watch_mirror,
            patch.object(
                case.send, "ForegroundSendService", return_value=nullcontext(owner)
            ) as start,
            patch.object(
                case.send.installed,
                "_observe_installed_workspace",
                return_value=nullcontext(object()),
            ),
            self.assertRaises(SystemExit) as raised,
            self.arm(plan),
        ):
            self.assertIsNone(start.call_args.kwargs["terminal_result"])
            self.assertNotIn("observe_deferred", start.call_args.kwargs)
            raise SystemExit(0)
        self.assertEqual(raised.exception.code, 0)
        watch_mirror.assert_not_called()
        self.result.publish.assert_called_once_with(
            browser="brave", evidence=evidence, repeat=repeat
        )

        # Out-of-order, duplicate, and prefix-only plans must refuse cleanly.
        self.controls.role = "primary"
        raw_body = plan.removeprefix(
            controls._TERMINAL_CASE_PREFIX + controls._DEFERRED_CASE_PREFIX
        )
        for bad in (
            controls._DEFERRED_CASE_PREFIX + controls._TERMINAL_CASE_PREFIX + raw_body,
            controls._TERMINAL_CASE_PREFIX * 2 + raw_body,
            controls._DEFERRED_CASE_PREFIX * 2 + raw_body,
            controls._TERMINAL_CASE_PREFIX,
            controls._DEFERRED_CASE_PREFIX,
        ):
            with (
                self.subTest(bad=bad[:16]),
                self.assertRaises(case.send.ForegroundSendRefused),
                self.arm(bad),
            ):
                self.fail("accepted malformed case plan prefix")

        # Real _ChildResult must agree on both feature switches.
        child_result = object.__new__(controls._ChildResult)
        child_result._terminal_enabled = False
        child_result._deferred_enabled = True
        with self.assertRaises(case.send.ForegroundSendRefused):
            with case.observe_console(
                self.handoff,
                self.controls,
                plan,
                workspace=_WORKSPACE,
                root=case.ROOT,
                result=child_result,
            ):
                self.fail("accepted mismatched _ChildResult feature flags")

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
