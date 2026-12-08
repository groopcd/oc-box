"""Offline checks for the authenticated ordered exercise callback boundary."""

from contextlib import contextmanager
import json
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import exercise_studio_installed_podman as exercise
from tools import run_studio_external_acceptance as contract_runner
from tools import studio_external_acceptance_contract as contract


class OrderedExerciseTests(unittest.TestCase):
    def test_common_live_gate_refuses_every_route_before_fixture_or_descriptor_custody(
        self,
    ):
        handoff = SimpleNamespace(profile=contract.WORKSPACE_ONLY_V2_PROFILE)
        with (
            patch.object(exercise, "_admitted_handoff", None),
            patch.object(exercise, "host_process"),
            patch.object(exercise, "exercise_parser"),
            patch.object(exercise, "admit_exercise", return_value=(handoff, contract)),
            patch.object(exercise, "fixture_modules") as fixtures,
        ):
            for name in (
                "brave",
                "firefox",
                "conversion-decline",
                "conversion-approve",
            ):
                with self.subTest(case=name):
                    context = SimpleNamespace(
                        _case_name=name, check_conversion_placement=lambda: True
                    )
                    with self.assertRaises(exercise.LiveDriversUnavailable):
                        exercise.run_workspace_only_v2_case(
                            name,
                            argv=(),
                            deadline=monotonic() + 5,
                            context=context,
                            ordered_runner=SimpleNamespace(
                                _CaseExerciseContext=SimpleNamespace
                            ),
                        )
                    self.assertIsNone(exercise._admitted_handoff)
            fixtures.assert_not_called()

    def test_private_suffix_must_be_explicit_and_present_once(self):
        marker = exercise._CASE_EXERCISE
        prefix = ["--source", "/synthetic/source"]
        self.assertEqual(
            exercise._ordered_prefix([*prefix, marker, "8", "brave"], marker),
            prefix,
        )
        for words in (
            prefix,
            [*prefix, marker, "2", "brave"],
            [*prefix, marker, "03", "brave"],
            [*prefix, marker, "8"],
            [*prefix, marker, "8", marker, "9", "brave"],
        ):
            with self.subTest(words=words), self.assertRaises(ValueError):
                exercise._ordered_prefix(words, marker)

    def test_runner_must_admit_the_same_root_owned_file_before_adapter_call(self):
        args = SimpleNamespace(runner=Path("/synthetic/runner"))
        runner_path = args.runner / exercise._RUNNER
        sha = "a" * 64
        options = {"--expect-runner-commit": "b" * 40}
        argv = ["--runner", str(args.runner), exercise._CASE_EXERCISE, "9", "brave"]
        with (
            patch.object(exercise, "host_process"),
            patch.object(exercise, "exercise_parser") as parser,
            patch.object(exercise, "_guest_runner_path", return_value=runner_path),
            patch.object(exercise, "parent_options", return_value=(123, options)),
            patch.object(exercise, "bootstrap_runner") as bootstrap,
        ):
            parser.return_value.parse_args.return_value = args
            runner = bootstrap.return_value = (SimpleNamespace(), sha)
            runner[0].workspace_only_v2_exercise_bootstrap = lambda _: (
                runner_path,
                "c" * 64,
            )
            entered = []
            runner[0].workspace_only_v2_exercise_entry = lambda *_: entered.append(True)
            with self.assertRaises(ValueError):
                exercise._ordered_exercise(argv)
            self.assertFalse(entered)

            runner[0].workspace_only_v2_exercise_bootstrap = lambda _: (
                runner_path,
                sha,
            )
            self.assertIsNone(exercise._ordered_exercise(argv))
            self.assertEqual(entered, [True])
            parser.return_value.parse_args.assert_called_with(argv[:2])
            bootstrap.assert_called_with(
                runner_path, options["--expect-runner-commit"], ordered=True
            )

    def test_retained_foreground_requires_exact_original_runner_trailer(self):
        runner_path = Path("/synthetic/runner/tools/run_studio_external_acceptance.py")
        digest = "a" * 64
        runner = SimpleNamespace(
            workspace_only_v2_exercise_bootstrap=lambda _: (runner_path, digest),
            _original_capture_words=contract_runner._original_capture_words,
            _xorg_actor_words=contract_runner._xorg_actor_words,
        )
        tail = ["brave", "1000", "1000", "case-pin", *("d" * 64 for _ in range(12))]
        words = (
            "--source",
            "/synthetic/source",
            exercise._CASE_EXERCISE,
            "8",
            *tail,
            contract_runner._ORIGINAL_CAPTURE_SLOT,
            "5",
            "1234",
            "xorg-actor-fd-v1",
            "11",
            "4321",
        )
        command = [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-B",
            str(runner_path),
            "--source",
            "/synthetic/source",
            exercise._CASE_RUNNER,
            "9",
            *tail,
            contract_runner._ORIGINAL_CAPTURE_SLOT,
            "6",
            "1234",
            "xorg-actor-fd-v1",
            "12",
            "4321",
        ]
        with patch.object(exercise, "process_command", return_value=command) as process:
            exercise._check_ordered_foreground(runner, runner_path, 123, digest, words)
            process.assert_called_with(123, maximum=32 * 1024)
            for index, replacement in (
                (-1, "4432"),
                (-4, "2234"),
                (-7, "other-case-pin"),
            ):
                original = command[index]
                command[index] = replacement
                with self.subTest(index=index), self.assertRaises(ValueError):
                    exercise._check_ordered_foreground(
                        runner, runner_path, 123, digest, words
                    )
                command[index] = original

    def test_no_fixture_dispatch_without_all_live_drivers_and_matching_store(self):
        profile = contract.WORKSPACE_ONLY_V2_PROFILE
        handoff = SimpleNamespace(profile=profile, receipt_sha="a" * 64)
        context = SimpleNamespace(store_sha256="b" * 64)
        argv = ["--source", "/synthetic/source"]
        args = SimpleNamespace()

        class DeclineObservation:
            store_sha256 = "b" * 64
            podman_version = "5.4.2"

            def case(self):
                return {"name": "conversion-decline"}

        calls = []

        def run(selected, *, disk_mount, deadline, context):
            self.assertIs(selected, handoff)
            self.assertIs(disk_mount, exercise.disk_mount)
            self.assertGreater(deadline, monotonic())
            self.assertIs(exercise._admitted_handoff, handoff)
            calls.append(context)
            return DeclineObservation()

        @contextmanager
        def fixtures(selected):
            self.assertIs(selected, handoff)
            modules = {
                exercise._CONVERSION_DECLINE: SimpleNamespace(
                    DeclineObservation=DeclineObservation, run=run
                )
            }
            yield modules.__getitem__

        def callback():
            return exercise.run_workspace_only_v2_case(
                "conversion-decline",
                argv=argv,
                deadline=monotonic() + 5,
                context=context,
            )

        with (
            patch.object(exercise, "_admitted_handoff", None),
            patch.object(exercise, "host_process"),
            patch.object(exercise, "exercise_parser") as parser,
            patch.object(
                exercise, "admit_exercise", return_value=(handoff, contract)
            ) as admit,
            patch.object(exercise, "fixture_modules", fixtures),
        ):
            parser.return_value.parse_args.return_value = args
            with self.assertRaises(exercise.LiveDriversUnavailable):
                callback()
            self.assertEqual(calls, [])
            self.assertIsNone(exercise._admitted_handoff)
            with patch.object(exercise, "require_live_drivers"):
                data, store, version, stock, operator = callback()
                self.assertEqual(
                    (store, version, stock, operator), ("b" * 64, "5.4.2", None, None)
                )
                self.assertEqual(
                    json.loads(data)["cases"], [{"name": "conversion-decline"}]
                )
                admit.assert_called_with(args, ordered_context=context)
                context.store_sha256 = "c" * 64
                with self.assertRaises(ValueError):
                    callback()
                self.assertTrue(all(item is context for item in calls))
            self.assertIsNone(exercise._admitted_handoff)

    def test_disabled_ordered_browser_refuses_before_taking_any_custody(self):
        handoff = SimpleNamespace(profile=contract.WORKSPACE_ONLY_V2_PROFILE)
        with (
            patch.object(exercise, "_admitted_handoff", None),
            patch.object(exercise, "host_process"),
            patch.object(exercise, "exercise_parser"),
            patch.object(exercise, "admit_exercise", return_value=(handoff, contract)),
            patch.object(exercise, "fixture_modules") as fixtures,
        ):
            for name in ("brave", "firefox"):
                with (
                    self.subTest(name=name),
                    self.assertRaises(exercise.LiveDriversUnavailable),
                ):
                    exercise.run_workspace_only_v2_case(
                        name,
                        argv=[],
                        deadline=monotonic() + 5,
                        context=object(),
                    )
                self.assertIsNone(exercise._admitted_handoff)
            fixtures.assert_not_called()
